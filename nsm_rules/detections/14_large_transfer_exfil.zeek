##! ============================================================================
##! [13-agg] Exfiltration - 호스트 단위 바이트 집계형 (S3 multipart 대응)  ※ 14번
##!
##!   - 10번(단일 연결 대용량)과 별개로, src 호스트가 1분 창에서 외부로 보낸
##!     orig TCP 페이로드 바이트를 SumStats 로 합산해 임계 초과를 본다.
##!   - 10번과의 충돌을 피하기 위해 독립 notice 타입(Exfil_Volume_Aggregate)을 쓴다.
##!     ※ 추후 삭제 가능성 있음 -> 증적도 자기완결적 1행만 남겨 제거가 깔끔하게.
##!
##! 집계 방식 (2026-11 개정, 검토 H3)
##!   - 이전: tcp_packet 이벤트(패킷마다 발생)에서 페이로드 길이를 매번 observe.
##!     Zeek 문서도 실시간 사용을 피하라고 하는 이벤트라 고대역에서 CPU 부하가 컸다.
##!   - 이제: 내부->외부 TCP 연결이 성립하면 ConnThreshold 로 "originator 가
##!     exfil_volume_step 바이트를 더 보낼 때마다" 깨어나, 그 시점의 페이로드 크기
##!     (c$orig$size) 증가분만 observe 한다. 연결 종료 시 남은 증가분을 반영한다.
##!       * 이벤트 빈도: 패킷마다 -> step(기본 1MB)마다
##!       * ConnThreshold 는 IP 헤더 포함 바이트로 깨어나지만, 집계는 페이로드 기준이다.
##!         (다운로드 시 내부 PC 가 보내는 ACK 헤더가 "외부 전송량"으로 잡히지 않는다)
##!       * 연결 진행 중에도 step 마다 반영되므로 장기 연결도 종료 전에 탐지된다.
##!   - 차이: 캡처 손실로 빠진 구간도 시퀀스 번호 기준으로 포함된다(실제 전송량에 더 가깝다).
##!     탐지 시점은 최대 step 만큼 늦어질 수 있다.
##!
##! 명시적 프록시(proxy_common.zeek)
##!   - PC -> 프록시 연결도 센다. 연결이 성립할 때 이미 아는 프록시(배운 프록시·proxy_servers)면 그때부터,
##!     처음 보는 프록시면 터널이 확인될 때(CONNECT 2xx 뒤 TLS 시작)부터 센다(그 전 바이트는 요청 한 줄과 ClientHello 뿐).
##!   - 프록시가 출발지인 연결(프록시 -> 인터넷)은 같은 전송을 PC 쪽에서 보므로 세지 않는다.
##! ============================================================================

@load base/frameworks/sumstats
@load base/frameworks/notice
@load base/utils/site
@load base/protocols/conn/thresholds
@load base/protocols/http
@load ./main
@load ./evidence_log
@load ./exceptions
@load ./proxy_common

module NSM;

export {
    const detect_exfil_volume_aggregate = T &redef;

    # 1분 집계
    const exfil_epoch = 1min &redef;

    # threshold 단계 (5MB)
    const exfil_thresholds: vector of double = vector(5.0 * 1024 * 1024) &redef;

    ## 연결당 집계 갱신 간격(바이트). originator 가 이만큼 더 보낼 때마다 반영한다.
    ##   작을수록 탐지가 빠르고 이벤트가 늘어난다. 임계(exfil_thresholds)보다 충분히 작게.
    const exfil_volume_step = 1024 * 1024 &redef;

    ## 근거·대상에 남길 상위 목적지 수(보낸 양 순, 근사).
    const exfil_top_dsts = 3 &redef;
}

## 추적 중인 연결(uid)별로 이미 반영한 페이로드 바이트.
global vol_reported: table[string] of count &read_expire=1hr;

event zeek_init()
{
    local r = SumStats::Reducer(
        $stream="nsm.exfil",
        $apply=set(SumStats::SUM)
    );
    # 목적지(직접 연결은 주소, 프록시 경유는 목적지 이름). TOPK 는 exfil_volume_step 단위 보고 횟수로
    #   세므로 보낸 양 순의 근사, UNIQUE 는 고유 목적지 수
    local r_dst = SumStats::Reducer(
        $stream="nsm.exfil.dst",
        $apply=set(SumStats::TOPK, SumStats::UNIQUE),
        $topk_size=50
    );

    SumStats::create([
        $name             = "nsm-detect-exfil",
        $epoch            = exfil_epoch,
        $reducers         = set(r, r_dst),

        # SMB와 동일 방식 (호환성 100%)
        $threshold_series = exfil_thresholds,

        $threshold_val(key: SumStats::Key, result: SumStats::Result) =
        {
            return result["nsm.exfil"]$sum;
        },

        $epoch_result=sumstats_epoch_noop,   # epoch 마다 임계 판정을 초기화(main.zeek 설명)
        $threshold_crossed(key: SumStats::Key, result: SumStats::Result) =
        {
            local total = result["nsm.exfil"]$sum;

            # 집계형(임시) -> src 단위 합성 증적 key. 개별 연결 row 는 남기지 않고
            # (tcp_packet 단위라 폭증) 호스트 단위 요약 1행만 적재한다.
            local eid = cat(key$host, "|exfil-vol-agg|", time_bucket(exfil_epoch));
            # 억제 중인 반복이면 근거도 쓰지 않는다(FR-C5). 식별자는 NOTICE 와 같아야 한다
            local nid = cat(key$host, "vol-agg");
            if ( NSM::notice_suppressed(Exfil_Volume_Aggregate, nid) )
                return;

            # 상위 목적지(보낸 양 순 근사)와 고유 목적지 수
            local rd = result["nsm.exfil.dst"];
            local tops: vector of string = vector();
            local top_ips: set[addr] = set();
            if ( rd?$topk && rd$num > 0 )
                {
                local tk = topk_get_top(rd$topk, exfil_top_dsts);
                for ( _ti, tv in tk )
                    {
                    # topk_get_top 은 마지막 순위가 같은 값을 모두 돌려주므로 개수를 직접 자른다
                    if ( |tops| >= exfil_top_dsts )
                        break;
                    local o = tv as SumStats::Observation;
                    if ( ! o?$str )
                        next;
                    tops += o$str;
                    if ( is_valid_ip(o$str) )
                        add top_ips[to_addr(o$str)];
                    }
                }
            local n_dst = rd?$unique ? rd$unique : |tops|;

            local ev = NSM::EvidenceInfo($ts=network_time(),
                $evidence_id=eid,
                $note=Exfil_Volume_Aggregate,
                $src=key$host,
                $operation="tcp_volume_aggregate",
                $detail=fmt("sum_bytes=%.0f window=%s top_dsts=%s dst_count=%d", total, exfil_epoch,
                            |tops| > 0 ? join_string_vec(tops, ",") : "-", n_dst));
            # 목적지가 한 주소뿐이면 근거 dst 에도 둔다
            if ( n_dst == 1 && |top_ips| == 1 )
                for ( ta in top_ips )
                    ev$dst = ta;
            NSM::write_evidence(ev);

            local nt = Notice::Info($note=Exfil_Volume_Aggregate,
                $src=key$host,
                $msg=fmt("Exfil (volume aggregate): %s sent %.2f MB in %s",
                         key$host,
                         total/(1024.0*1024.0),
                         exfil_epoch),
                $sub=fmt("top_dsts=%s dst_count=%d", |tops| > 0 ? join_string_vec(tops, ",") : "-", n_dst),
                $identifier=nid,
                $suppress_for=suppress_vol_agg,
                $evidence_id=eid);
            # 대상: 상위 목적지 중 주소(프록시 경유 목적지 이름은 근거 top_dsts 에만). 수는 고유 목적지 수
            NSM::set_notice_targets(nt, top_ips, n_dst);
            NOTICE(nt);
        }
    ]);
}

# =====================================================
# 연결 단위 + ConnThreshold (S3 multipart 대응)
# =====================================================

## 연결의 orig 페이로드 증가분을 SumStats 에 반영한다.
function vol_report(c: connection)
    {
    if ( c$uid !in vol_reported )
        return;
    local cur = c$orig$size;
    local prev = vol_reported[c$uid];
    if ( cur <= prev )
        return;
    # 예외(예외 파일): 허용한 백업·동기화 목적지 등. 맞으면 이 연결은 더 세지 않는다
    if ( NSM::exception_drop_agg(Exfil_Volume_Aggregate, c) )
        {
        delete vol_reported[c$uid];
        return;
        }
    # 목적지를 먼저 넣는다(임계는 nsm.exfil observe 에서 판정되므로 이번 증가분의 목적지가 포함되게)
    local label = NSM::conn_via_proxy(c) ? NSM::conn_dest_name(c) : cat(c$id$resp_h);
    if ( label != "" )
        {
        # 보낸 양 비중: exfil_volume_step 단위 1회(최소 1회, 최대 16회)
        local w = ( cur - prev ) / exfil_volume_step;
        if ( w < 1 )
            w = 1;
        if ( w > 16 )
            w = 16;
        local wi = 0;
        while ( wi < w )
            {
            SumStats::observe("nsm.exfil.dst", [$host=c$id$orig_h], [$str=label]);
            ++wi;
            }
        }
    SumStats::observe("nsm.exfil", [$host=c$id$orig_h], [$num=cur - prev]);
    vol_reported[c$uid] = cur;
    }

function vol_track(c: connection)
    {
    vol_reported[c$uid] = 0;
    ConnThreshold::set_bytes_threshold(c, exfil_volume_step, T);
    }

event connection_established(c: connection)
    {
    if ( ! detect_exfil_volume_aggregate )
        return;
    if ( ! exfil_outbound(c) )
        return;
    vol_track(c);
    }

# 처음 보는 프록시로 간 연결은 프록시 터널이 확인될 때(CONNECT 2xx 뒤 TLS 시작, proxy_common 이 배운 뒤) 세기 시작한다
event NSM::proxy_tunnel_confirmed(c: connection)
    {
    if ( ! detect_exfil_volume_aggregate || c$uid in vol_reported )
        return;
    if ( ! exfil_outbound(c) )
        return;
    vol_track(c);
    }

event ConnThreshold::bytes_threshold_crossed(c: connection, threshold: count, is_orig: bool)
    {
    if ( ! is_orig || c$uid !in vol_reported )
        return;
    vol_report(c);
    ConnThreshold::set_bytes_threshold(c, threshold + exfil_volume_step, T);
    }

event connection_state_remove(c: connection)
    {
    if ( c$uid !in vol_reported )
        return;
    vol_report(c);
    delete vol_reported[c$uid];
    }
