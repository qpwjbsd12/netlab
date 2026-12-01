# NetLab — 브라우저에서 배우는 네트워크 시뮬레이터

가상 PC·서버·스위치·라우터·방화벽을 케이블로 연결하고, 실제 장비처럼 CLI로 설정하며,
**패킷 하나하나가 왜 그렇게 움직이는지 한국어 해설과 함께** 볼 수 있는 학습용 네트워크 시뮬레이터입니다.

설치가 필요 없습니다. `index.html`을 더블클릭하면 바로 실행됩니다 (외부 라이브러리 0개, 순수 HTML/CSS/JavaScript).

## 주요 기능

| 분류 | 내용 |
|---|---|
| **L2** | 이더넷 프레임, 스위치 MAC 학습/플러딩, VLAN, 802.1Q 트렁크 |
| **L3** | ARP, IPv4, ICMP(ping/tracert), TTL, 정적 라우팅(Longest Prefix Match), 서브인터페이스(Router-on-a-Stick) |
| **L4** | TCP 3-way/4-way handshake, Seq/Ack 번호, RST, UDP |
| **서비스** | DHCP(DORA), DNS, HTTP |
| **라우터 기능** | 표준/확장 ACL, NAT(PAT·정적), DHCP 서버 |
| **방화벽** | 상태 기반(Stateful) 검사, 기본 차단 정책, SYN/ICMP 속도 제한, DMZ 구성 |
| **스위치 보안** | Port Security, DHCP Snooping, Dynamic ARP Inspection |
| **공격 재현** | ARP 스푸핑(MITM), MAC 플러딩, DHCP 고갈·가짜 서버, 포트 스캔, SYN Flood, Ping Flood |
| **학습 도구** | 패킷 애니메이션, 이벤트별 "왜?" 해설, 계층별 패킷 해부, 단계 실행, 속도 조절 |
| **기타** | Cisco IOS 스타일 CLI(축약 명령 `sh ip int br` 지원), JSON 저장/불러오기, 공유 링크 |

> 공격 기능은 시뮬레이터 내부의 가상 장비에만 작동하는 **교육용 재현**이며, 실제 네트워크로 패킷을 보내지 않습니다.

## 실습 랩 (10종)

각 랩은 미리 구성된 토폴로지 + 단계별 가이드로 이루어져 있으며, 가이드의 명령 블록을 클릭하면 해당 장비에서 바로 실행됩니다.

1. ARP와 Ping — 같은 네트워크 통신
2. 라우팅 — 게이트웨이와 정적 경로 (고장 난 라우팅 고치기)
3. VLAN · 트렁크 · Inter-VLAN 라우팅
4. DHCP · DNS · TCP 3-way Handshake
5. NAT(PAT)와 ACL
6. 방화벽 정책과 DMZ
7. [공격/방어] ARP 스푸핑 ↔ DAI
8. [공격/방어] MAC 플러딩 ↔ Port Security
9. [공격/방어] DHCP 고갈·가짜 서버 ↔ DHCP Snooping
10. [공격/방어] 포트 스캔 · SYN Flood ↔ 방화벽 · SYN 쿠키

## 실행 방법

- **가장 간단히**: `index.html`을 브라우저(Chrome/Edge)로 엽니다.
- **로컬 서버로**: `python -m http.server 8765` 실행 후 <http://localhost:8765> 접속.
- **테스트**: `tests/index.html`을 열면 10개 랩 시나리오를 엔진 수준에서 자동 검증합니다.

## 사용법 요약

- 왼쪽에서 장비 추가 → **🔌 케이블**로 두 장비를 차례로 클릭해 연결 → 장비를 클릭하면 아래 터미널이 그 장비의 콘솔이 됩니다.
- PC: `ip 192.168.1.10 255.255.255.0 192.168.1.1`, `ping`, `tracert`, `arp -a`, `ipconfig /renew`, `nslookup`, `http`, `telnet`
- 라우터/스위치/방화벽: `enable` → `configure terminal` → … (`?` 로 현재 모드의 명령 목록)
- 오른쪽 **패킷 흐름** 탭에서 각 이벤트의 해설을 읽고, 클릭해서 헤더 필드를 확인합니다.

## 구조

```
index.html        화면 뼈대
css/style.css     스타일
js/core.js        IP 유틸, 이산 사건 시뮬레이터(이벤트 큐·가상 시계), IOS 명령 매처, 패킷 해설
js/l3.js          IP 스택(ARP·라우팅·ICMP), 호스트(TCP 상태 머신·DHCP·DNS·HTTP)
js/switch.js      L2 스위치(VLAN·Port Security·DHCP Snooping·DAI)
js/router.js      라우터(ACL·NAT·DHCP 서버), 상태 기반 방화벽
js/attack.js      공격자 PC (교육용 공격 재현)
js/labs.js        실습 랩 토폴로지와 가이드
js/ui.js          SVG 토폴로지, 애니메이션, 터미널, 이벤트 패널
tests/            엔진 자동 테스트
```

설계 포인트
- **이산 사건 시뮬레이션**: 모든 프레임 전달과 타이머(ARP 재시도, TCP 타임아웃 등)는 가상 시계의 이벤트 큐로 처리됩니다. UI 없이도 엔진만 끝까지 돌릴 수 있어 테스트가 결정적입니다.
- **설정 = 명령 목록**: 각 장비의 `running-config`를 그대로 저장하고, 불러올 때 CLI로 다시 실행합니다. 랩·저장 파일·공유 링크가 모두 같은 형식을 씁니다.
- **실제 프로토콜 흐름을 그대로**: 호스트는 서브넷 비교 → 게이트웨이 결정 → ARP → 캡슐화 순서로 동작하고, 라우터는 TTL 감소·MAC 재작성·ICMP 오류 생성을 수행합니다.

## 한계 (아직 없는 것)

동적 라우팅(OSPF/RIP), STP, IPv6, TCP 재전송/윈도우 제어, DHCP Relay, VPN은 구현되어 있지 않습니다.
스위치 루프는 STP 대신 홉 수 제한으로 멈추며, 그 이유를 이벤트로 설명합니다.

## GitHub Pages로 공개하기

1. GitHub에 새 저장소를 만들고 이 폴더를 push 합니다.
2. 저장소 **Settings → Pages → Branch: main / (root)** 선택 후 저장.
3. 잠시 뒤 `https://<사용자명>.github.io/<저장소명>/` 에서 누구나 접속할 수 있습니다.
