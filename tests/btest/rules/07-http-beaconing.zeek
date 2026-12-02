# @TEST-DOC: 07 HTTP 비커닝 — 30초 주기(10.0.0.60)와 비콘 누락이 섞인 30초 주기(10.0.0.62) 탐지, 불규칙 간격(10.0.0.61) 미탐
# @TEST-EXEC: zeek -C -r $TRACES/http_beacon.pcap $PKG $SETUP %INPUT
# @TEST-EXEC: assert-rows notice.log eq 1 note=NSM::HTTP_Beaconing src=10.0.0.60
# @TEST-EXEC: assert-rows notice.log eq 1 note=NSM::HTTP_Beaconing src=10.0.0.62
# @TEST-EXEC: assert-rows notice.log eq 0 note=NSM::HTTP_Beaconing src=10.0.0.61
# @TEST-EXEC: assert-rows nsm_detection.log eq 1 diagnosis=NSM.C2.HttpBeaconing attacker=10.0.0.60
# 직접 연결이면 C2 주소가 대상(notice dst·victims)
# @TEST-EXEC: assert-rows notice.log eq 1 note=NSM::HTTP_Beaconing src=10.0.0.60 dst=93.184.215.14
# @TEST-EXEC: assert-rows nsm_detection.log eq 1 rule=HTTP_Beaconing attacker=10.0.0.60 victims=93.184.215.14 victim_count=1 dst_names=update.beacon-c2.net
# @TEST-EXEC: assert-evidence-join NSM::HTTP_Beaconing
