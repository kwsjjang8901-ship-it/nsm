# @TEST-DOC: 14 볼륨 집계의 상위 목적지와 대상(테스트 임계 10MB, 마지막 연결에서 넘김). 직접 연결 4곳(512KB·2MB·3MB·5MB)으로 보낸 .10 은 근거 top_dsts 가 보낸 양 순 3곳, dst_count=4, nsm_detection victims 는 상위 3개 주소(주소 순)·victim_count=4. 프록시 경유 .11 은 top_dsts 가 목적지 이름이고 victims 는 비며 이름이 dst_names 에 남는다
# @TEST-EXEC: zeek -C -r $TRACES/exfil_multi_dst.pcap $PKG $SETUP %INPUT
# @TEST-EXEC: assert-rows notice.log eq 1 note=NSM::Exfil_Volume_Aggregate src=10.0.82.10 "sub=top_dsts=93.184.216.40,93.184.216.41,93.184.216.42 dst_count=4"
# @TEST-EXEC: log-cut note src detail < evidence.log | awk -F'\t' '$1=="NSM::Exfil_Volume_Aggregate" && $2=="10.0.82.10" && $3 ~ / top_dsts=93\.184\.216\.40,93\.184\.216\.41,93\.184\.216\.42 dst_count=4$/ {n++} END {exit !(n==1)}'
# @TEST-EXEC: assert-rows evidence.log eq 1 note=NSM::Exfil_Volume_Aggregate src=10.0.82.10 dst=-
# @TEST-EXEC: assert-rows nsm_detection.log eq 1 rule=Exfil_Volume_Aggregate attacker=10.0.82.10 victims=93.184.216.40,93.184.216.41,93.184.216.42 victim_count=4
# @TEST-EXEC: assert-rows notice.log eq 1 note=NSM::Exfil_Volume_Aggregate src=10.0.82.11 "sub=top_dsts=files.example.org,backup.example.net dst_count=2"
# @TEST-EXEC: assert-rows nsm_detection.log eq 1 rule=Exfil_Volume_Aggregate attacker=10.0.82.11 victims=- dst_names=backup.example.net,files.example.org
# @TEST-EXEC: assert-evidence-join NSM::Exfil_Volume_Aggregate

redef NSM::exfil_thresholds = vector(10.0 * 1024 * 1024);
