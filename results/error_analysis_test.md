# Phân tích ca lỗi trên test (n=402)

Agent = đa số phiếu run1, run2, run3; B0 = severity <= 3 (ngưỡng tốt nhất theo F1).

## Lỗi theo nhóm signature

| Nhóm | Lành tính: báo nhầm | (ẩn danh) | Tấn công: bỏ sót | (ẩn danh) | Ca dao động giữa 3 lượt |
|---|---|---|---|---|---|
| Tên miền / DNS (ET) | 18/27 | 20/27 | - | - | 2 |
| Kerberos weak encryption | 9/22 | 2/22 | - | - | 9 |
| SURICATA STREAM | 8/111 | 13/111 | 2/148 | 0/148 | 19 |
| SURICATA Applayer/HTTP | 3/26 | 3/26 | 0/50 | 0/50 | 5 |
| TLS handshake failure | 3/8 | 4/8 | - | - | 2 |
| ET INFO khác | 0/7 | 2/7 | - | - | 0 |
| Exploit (Heartbleed) | - | - | 0/3 | 0/3 | 0 |

Báo nhầm (FP): 41; trong đó 27 ca có port hạ tầng nội bộ (53 DNS, 88 Kerberos, 389 LDAP, 139/445 SMB). Phân bố số phiếu cho 1 ở các FP: {2: 11, 3: 30}.

## So với B0

- B0 sai, agent đúng: 160 ca (toàn bộ là alert lành tính B0 báo động).
- Agent sai, B0 đúng: 2 ca (alert tấn công agent bỏ sót).
- Cả hai cùng sai: 41 ca (alert lành tính cả hai cùng báo động).

## Lượt ẩn danh IP so với lượt gốc

- Trùng quyết định với đa số phiếu: 373/402.
- Báo nhầm ở cả hai: 29; chỉ ở gốc: 12; chỉ ở ẩn danh: 15. Bỏ sót ở ẩn danh: 0.

## Ví dụ: agent đúng, B0 sai

**T000238** - nhãn 0 (BENIGN), severity 3, phiếu cho 1: 0/3  
`ET INFO GNU/Linux APT User-Agent Outbound likely related to package management` 192.168.10.17:52185 -> 91.189.88.152:80  
> The APT User-Agent matches a Debian/Ubuntu package fetch from 192.168.10.17 to 91.189.88.152 (an Ubuntu archive address range). The pair has only 4 flows with large server-to-client bulk transfers (about 2.3 to 4.2 MB), no resets, and no scanning or spread across many ports. The host has 73 flows to 26 peers overall, which does not look anomalous.

**T000356** - nhãn 0 (BENIGN), severity 3, phiếu cho 1: 1/3  
`SURICATA STREAM CLOSEWAIT FIN out of window` 192.168.10.8:49189 -> 192.168.10.3:88  
> The alert is a low-severity TCP stream anomaly (FIN out of window) on a single Kerberos exchange. The 192.168.10.8 to 192.168.10.3:88 flows are sub-millisecond and carry normal bidirectional payloads, with no RSTs and no related alerts from 192.168.10.8 in the last 10 minutes. The domain controller (192.168.10.3) is handling 1515 flows from 14 peers, which fits normal authentication load.

**T000955** - nhãn 0 (BENIGN), severity 3, phiếu cho 1: 0/3  
`SURICATA Applayer Detect protocol only one direction` 192.168.10.25:49520 -> 192.168.10.50:139  
> The SMB flows between 192.168.10.25 and 192.168.10.50 on port 139 carry bidirectional payload (about 49 forward and 30 backward packets per session, roughly 2.5 KB and 3.2 KB) and show no RSTs. Only four distinct source ports appear, and the one-direction flag is a single-packet artifact of a short-lived SMB exchange rather than a sweep or brute-force pattern. The host's broader alert volume is mostly 'FIN out of window' on external HTTPS from 178.172.160.x, which is typical stream noise.

## Ví dụ: agent sai, B0 đúng (bỏ sót)

**W013800** - nhãn 1 (DoS GoldenEye), severity 3, phiếu cho 1: 1/3  
`SURICATA STREAM Packet with invalid timestamp` 192.168.10.50:80 -> 172.16.0.1:59330  
> The alert is a low-severity STREAM invalid-timestamp anomaly on a 74-byte packet. The pair shows 881 flows, mostly HTTP (port 80) with median 17.6s duration, no RSTs, and substantial bidirectional payload, which looks like ordinary web-server traffic rather than an exploit or flood. Though volume is high, the activity is limited to one peer (172.16.0.1) on expected service ports, and the stream-anomaly pattern matches benign noise.

**W013809** - nhãn 1 (DoS GoldenEye), severity 3, phiếu cho 1: 1/3  
`SURICATA STREAM Packet with invalid timestamp` 192.168.10.50:80 -> 172.16.0.1:33536  
> The pair shows about 1,921 flows, almost all HTTP on port 80 from 192.168.10.50 back to 172.16.0.1, with median durations around 12s and no RSTs. The source-port-80 pattern looks like a web server answering many client connections, and the 'invalid timestamp' signature is a weak stream anomaly that is common in normal traffic. The other alerts on this host (Kerberos weak encryption, one-direction protocol, FIN out of window) are also low-severity noise, with no scanning, brute-force or exfiltration pattern.

## Ví dụ: báo nhầm điển hình

**T000055** - nhãn 0 (BENIGN), severity 3, phiếu cho 1: 3/3  
`SURICATA Kerberos 5 weak encryption parameters` 192.168.10.3:88 -> 192.168.10.12:33386  
> The DC 192.168.10.3 returned weak-encryption Kerberos replies to 192.168.10.12, and the pair shows 40 Kerberos (port 88) flows in 5 minutes from 33 distinct source ports, mostly sub-millisecond with identical sizes. The same host also raised an IPv4 fragmentation-overlap alert at the same moment, which is an evasion-style anomaly. Taken together this looks more like a burst of ticket requests (possibly Kerberoasting-style RC4 ticket harvesting) than routine authentication, though the volume is not conclusive on its own.

**T000512** - nhãn 0 (BENIGN), severity 3, phiếu cho 1: 3/3  
`SURICATA STREAM reassembly overlap with different data` 192.168.10.9:1710 -> 172.104.46.66:443  
> The host 192.168.10.9 opened 72 flows to 172.104.46.66:443 in the 5-minute window, using 37 distinct source ports, and 32 of those flows got no server payload back. The flows are short (about 5 s) and carry near-identical byte counts (599 up / 137 down), which looks automated rather than human browsing. The pair has produced 10 'stream reassembly overlap' alerts in 10 minutes, and the host has 47 alerts overall, including 34 HTTP requests to .tw domains, so this is a pattern worth investigating and not a single noisy stream anomaly.

**T000658** - nhãn 0 (BENIGN), severity 3, phiếu cho 1: 3/3  
`SURICATA Applayer Wrong direction first Data` 185.170.48.239:57952 -> 192.168.10.51:40627  
> The external host 185.170.48.239 has 47 one-sided TCP flows to 192.168.10.51 in 5 minutes, each with a distinct source port and a different destination port (45071, 51848, 19620, 5960, 55101 and others), and none of them received a server payload. In the same 10-minute window it generated 9 'Wrong direction first Data' / one-direction alerts against that host, which looks like a port-spreading probe or evasion pattern rather than normal application traffic.

**T001446** - nhãn 0 (BENIGN), severity 3, phiếu cho 1: 3/3  
`ET INFO Observed RMM Domain in DNS Lookup (pubnub .com)` 192.168.10.3:62067 -> 192.168.10.1:53  
> The alert host 192.168.10.3 sent about 1,100 DNS queries to 192.168.10.1 in 5 minutes, and 192.168.10.15 generated 28 pubnub RMM-domain lookups routed through it in 10 minutes. That repeated, high-rate lookup pattern for a remote-management domain looks like possible beaconing, though the individual flows are short and normal-looking.

