/* NetLab 실습 랩 — 토폴로지 + 학습 가이드 */
(function (g) {
  'use strict';
  const NL = g.NL;
  // 클릭하면 해당 장비 터미널에서 실행되는 명령 블록
  const run = (dev, cmds) => `<pre class="run" data-dev="${dev}">${cmds.trim()}</pre>`;
  const ifc = (name, ip, mask, extra) => [`interface ${name}`, ` ip address ${ip} ${mask}`].concat(extra || [], [' no shutdown']);
  const M24 = '255.255.255.0';

  NL.labs = [
    /* ------------------------------------------------------------------ 1 */
    {
      id: 'arp-ping', level: '기초', title: '1. ARP와 Ping — 같은 네트워크 통신',
      summary: 'PC 3대와 스위치. ping 한 번에 ARP → ICMP가 어떤 순서로 오가는지 관찰합니다.',
      topo: {
        devices: [
          { type: 'pc', name: 'PC1', x: 150, y: 150, config: [`ip 192.168.1.10 ${M24}`] },
          { type: 'pc', name: 'PC2', x: 150, y: 410, config: [`ip 192.168.1.20 ${M24}`] },
          { type: 'pc', name: 'PC3', x: 850, y: 280, config: [`ip 192.168.1.30 ${M24}`] },
          { type: 'switch', name: 'SW1', x: 500, y: 280, config: [] },
        ],
        links: [['PC1', 'eth0', 'SW1', 'Fa0/1'], ['PC2', 'eth0', 'SW1', 'Fa0/2'], ['PC3', 'eth0', 'SW1', 'Fa0/3']],
      },
      guide: `
<h3>목표</h3><p>"ping이 된다"는 한 문장 뒤에 숨어 있는 <b>ARP → 스위치 MAC 학습 → ICMP</b> 과정을 눈으로 확인합니다.</p>
<h3>실습</h3>
<ol>
<li>PC1의 ARP 캐시가 비어 있는지 확인합니다. (회색 상자를 <b>클릭하면 그 장비에서 실행</b>됩니다)${run('PC1', 'arp -a')}</li>
<li>속도를 0.5x로 낮추고 PC1에서 PC2로 ping을 보냅니다. 패킷이 움직이는 모습과 오른쪽 <b>패킷 흐름</b> 탭을 함께 보세요.${run('PC1', 'ping 192.168.1.20')}</li>
<li>다시 ARP 캐시와 스위치의 MAC 테이블을 확인합니다.${run('PC1', 'arp -a')}${run('SW1', 'show mac address-table')}</li>
<li>한 번 더 ping을 보내 보세요. 이번에는 ARP 없이 바로 ICMP가 나갑니다. 왜일까요?</li>
</ol>
<h3>관찰 포인트</h3>
<ul>
<li><b>ARP 요청은 브로드캐스트</b>: 노란 패킷(ARP?)이 PC2뿐 아니라 PC3에게도 갑니다. PC3는 자기 IP가 아니라서 버립니다.</li>
<li><b>ARP 응답은 유니캐스트</b>: 스위치가 방금 PC1의 MAC을 학습했기 때문에 PC1 포트로만 보냅니다.</li>
<li><b>첫 ping이 느린 이유</b>: 첫 번째 응답 시간이 나머지보다 깁니다. ARP 왕복 시간이 더해졌기 때문입니다.</li>
<li>이벤트를 클릭하면 <b>패킷 해부</b>(L2/L3/L4 헤더 필드)를 볼 수 있습니다.</li>
</ul>
<h3>핵심 개념 (면접 단골)</h3>
<ul>
<li>IP 주소는 "어디로", MAC 주소는 "바로 다음 누구에게". 같은 LAN 안의 실제 전달은 MAC으로 이루어집니다.</li>
<li>스위치는 <b>출발지 MAC으로 학습</b>하고 <b>목적지 MAC으로 전달</b>합니다. 모르면 플러딩.</li>
<li>같은 네트워크인지는 <code>내 IP AND 마스크 == 상대 IP AND 마스크</code> 로 판단합니다.</li>
</ul>
<h3>더 해보기</h3>
<p>PC3의 IP를 다른 대역으로 바꾸고 ping을 보내면 어떻게 될까요?${run('PC3', 'ip 192.168.2.30 255.255.255.0')}${run('PC1', 'ping 192.168.2.30')}→ ARP조차 보내지 않고 "경로 없음"이 됩니다. 다른 네트워크로 가려면 <b>게이트웨이(라우터)</b>가 필요합니다 → 랩 2</p>`,
    },
    /* ------------------------------------------------------------------ 2 */
    {
      id: 'routing', level: '기초', title: '2. 라우팅 — 게이트웨이와 정적 경로',
      summary: '라우터 2대로 연결된 두 네트워크. 빠진 경로를 직접 찾아 추가합니다.',
      topo: {
        devices: [
          { type: 'pc', name: 'PC1', x: 80, y: 280, config: [`ip 192.168.1.10 ${M24} 192.168.1.1`] },
          { type: 'switch', name: 'SW1', x: 250, y: 280, config: [] },
          { type: 'router', name: 'R1', x: 420, y: 280, config: [...ifc('Gi0/0', '192.168.1.1', M24), ...ifc('Gi0/1', '10.0.0.1', '255.255.255.252'), `ip route 192.168.2.0 ${M24} 10.0.0.2`] },
          { type: 'router', name: 'R2', x: 600, y: 280, config: [...ifc('Gi0/0', '192.168.2.1', M24), ...ifc('Gi0/1', '10.0.0.2', '255.255.255.252')] },
          { type: 'switch', name: 'SW2', x: 770, y: 280, config: [] },
          { type: 'pc', name: 'PC2', x: 930, y: 280, config: [`ip 192.168.2.10 ${M24} 192.168.2.1`] },
        ],
        links: [['PC1', 'eth0', 'SW1', 'Fa0/1'], ['SW1', 'Fa0/8', 'R1', 'Gi0/0'], ['R1', 'Gi0/1', 'R2', 'Gi0/1'], ['R2', 'Gi0/0', 'SW2', 'Fa0/8'], ['SW2', 'Fa0/1', 'PC2', 'eth0']],
      },
      guide: `
<h3>목표</h3><p>다른 네트워크와 통신할 때 <b>게이트웨이</b>, <b>라우팅 테이블</b>, <b>TTL</b>이 어떻게 쓰이는지 이해하고, 고장 난 라우팅을 직접 고칩니다.</p>
<h3>실습</h3>
<ol>
<li>PC1에서 PC2로 ping을 보냅니다. <b>실패합니다.</b>${run('PC1', 'ping 192.168.2.10')}</li>
<li>패킷 흐름 탭에서 패킷이 <b>어디까지 갔다가 어디서 버려졌는지</b> 찾아보세요. (힌트: 요청은 PC2까지 도착합니다. 응답이 문제입니다.)</li>
<li>두 라우터의 라우팅 테이블을 비교합니다.${run('R1', 'enable\nshow ip route')}${run('R2', 'enable\nshow ip route')}</li>
<li>R2에는 192.168.1.0/24로 돌아가는 경로가 없습니다. 추가합니다.${run('R2', 'configure terminal\nip route 192.168.1.0 255.255.255.0 10.0.0.1\nend\nshow ip route')}</li>
<li>다시 ping, 그리고 경로 추적.${run('PC1', 'ping 192.168.2.10')}${run('PC1', 'tracert 192.168.2.10')}</li>
</ol>
<h3>관찰 포인트</h3>
<ul>
<li>PC1은 목적지가 다른 대역임을 알고 <b>PC2가 아니라 게이트웨이(192.168.1.1)의 MAC</b>을 ARP로 묻습니다.</li>
<li>패킷 해부를 열어 보세요. 라우터를 지날 때마다 <b>MAC 주소는 바뀌고 IP 주소는 그대로</b>이며, TTL이 1씩 줄어듭니다.</li>
<li>ping 응답의 TTL 값: PC2는 128로 보냈는데 126으로 도착합니다(라우터 2개 통과).</li>
<li>tracert는 TTL=1,2,3…으로 보내 각 라우터가 돌려주는 <b>ICMP Time Exceeded</b>로 경로를 알아냅니다.</li>
</ul>
<h3>핵심 개념</h3>
<ul>
<li><b>라우팅은 양방향</b>이어야 합니다. "가는 길은 있는데 오는 길이 없는" 문제는 실무 장애의 단골 원인입니다.</li>
<li>라우터는 <b>Longest Prefix Match</b>로 가장 구체적인 경로를 고릅니다. <code>0.0.0.0/0</code>은 어디에도 안 맞을 때 쓰는 기본 경로.</li>
<li>Cisco 라우터 인터페이스는 기본이 <code>shutdown</code>입니다. <code>no shutdown</code>을 빼먹는 실수가 가장 흔합니다.</li>
</ul>
<h3>더 해보기</h3>
<p>R1의 정적 경로를 지우고 기본 경로로 바꿔 보세요.${run('R1', 'configure terminal\nno ip route 192.168.2.0 255.255.255.0 10.0.0.2\nip route 0.0.0.0 0.0.0.0 10.0.0.2\nend\nshow ip route')}</p>`,
    },
    /* ------------------------------------------------------------------ 3 */
    {
      id: 'vlan', level: '중급', title: '3. VLAN · 트렁크 · Inter-VLAN 라우팅',
      summary: '스위치 2대에 걸친 VLAN 10/20. 802.1Q 태그와 Router-on-a-Stick을 구성합니다.',
      topo: {
        devices: [
          { type: 'router', name: 'R1', x: 360, y: 90, config: [] },
          { type: 'switch', name: 'SW1', x: 360, y: 300, config: ['vlan 10', ' name SALES', 'vlan 20', ' name DEV', 'interface Fa0/1', ' switchport access vlan 10', 'interface Fa0/2', ' switchport access vlan 20', 'interface Fa0/7', ' switchport mode trunk', 'interface Fa0/8', ' switchport mode trunk'] },
          { type: 'switch', name: 'SW2', x: 680, y: 300, config: ['vlan 10', ' name SALES', 'vlan 20', ' name DEV', 'interface Fa0/1', ' switchport access vlan 10', 'interface Fa0/2', ' switchport access vlan 20', 'interface Fa0/8', ' switchport mode trunk'] },
          { type: 'pc', name: 'PC1', x: 150, y: 210, config: [`ip 192.168.10.11 ${M24} 192.168.10.1`] },
          { type: 'pc', name: 'PC2', x: 150, y: 420, config: [`ip 192.168.20.12 ${M24} 192.168.20.1`] },
          { type: 'pc', name: 'PC3', x: 890, y: 210, config: [`ip 192.168.10.13 ${M24} 192.168.10.1`] },
          { type: 'pc', name: 'PC4', x: 890, y: 420, config: [`ip 192.168.20.14 ${M24} 192.168.20.1`] },
        ],
        links: [['PC1', 'eth0', 'SW1', 'Fa0/1'], ['PC2', 'eth0', 'SW1', 'Fa0/2'], ['PC3', 'eth0', 'SW2', 'Fa0/1'], ['PC4', 'eth0', 'SW2', 'Fa0/2'], ['SW1', 'Fa0/8', 'SW2', 'Fa0/8'], ['SW1', 'Fa0/7', 'R1', 'Gi0/0']],
      },
      guide: `
<h3>목표</h3><p>VLAN으로 브로드캐스트 도메인을 나누고, 트렁크로 여러 VLAN을 한 케이블에 실어 보내고, 라우터로 VLAN 간 통신을 연결합니다.</p>
<p>PC1·PC3 = VLAN 10 (192.168.10.0/24), PC2·PC4 = VLAN 20 (192.168.20.0/24)</p>
<h3>실습</h3>
<ol>
<li>스위치 설정을 확인합니다.${run('SW1', 'enable\nshow vlan')}</li>
<li>같은 VLAN끼리 ping (스위치 2대를 건너감).${run('PC1', 'ping 192.168.10.13')}SW1→SW2 구간 이벤트를 클릭해 <b>802.1Q VLAN 태그 10</b>이 붙은 것을 확인하세요. PC에 도착할 때는 태그가 제거됩니다.</li>
<li>ARP 브로드캐스트가 <b>VLAN 20의 PC2·PC4에게는 가지 않는 것</b>을 확인하세요. 이것이 브로드캐스트 도메인 분리입니다.</li>
<li>다른 VLAN으로 ping → 실패. 게이트웨이(192.168.20.1 / 192.168.10.1)가 아직 없습니다.${run('PC1', 'ping 192.168.20.12')}</li>
<li>R1에 <b>서브인터페이스</b>를 만들어 VLAN별 게이트웨이를 구성합니다 (Router-on-a-Stick).${run('R1', 'enable\nconfigure terminal\ninterface g0/0\nno shutdown\ninterface g0/0.10\nencapsulation dot1Q 10\nip address 192.168.10.1 255.255.255.0\ninterface g0/0.20\nencapsulation dot1Q 20\nip address 192.168.20.1 255.255.255.0\nend\nshow ip interface brief')}</li>
<li>다시 ping. 패킷이 트렁크를 타고 라우터까지 올라갔다가(태그 10) 같은 케이블로 내려옵니다(태그 20).${run('PC1', 'ping 192.168.20.12')}</li>
</ol>
<h3>핵심 개념</h3>
<ul>
<li><b>액세스 포트</b>: VLAN 하나에 소속, 태그 없음(PC 연결). <b>트렁크 포트</b>: 여러 VLAN을 802.1Q 태그로 구분(스위치·라우터 연결).</li>
<li>VLAN이 다르면 L2로는 절대 통신할 수 없습니다. 반드시 L3 장비(라우터, L3 스위치)를 거쳐야 하고, 거기에 ACL을 걸어 부서 간 접근을 통제합니다.</li>
<li>Native VLAN(기본 1)은 트렁크에서 태그 없이 전달됩니다. 보안상 사용하지 않는 VLAN으로 바꾸는 것이 권장됩니다(VLAN 호핑 방지).</li>
</ul>
<h3>더 해보기</h3>
<p>트렁크에서 VLAN 20을 빼면?${run('SW1', 'configure terminal\ninterface fa0/8\nswitchport trunk allowed vlan 10\nend')}${run('PC2', 'ping 192.168.20.14')}</p>`,
    },
    /* ------------------------------------------------------------------ 4 */
    {
      id: 'dhcp-dns-tcp', level: '중급', title: '4. DHCP · DNS · TCP 3-way Handshake',
      summary: 'IP 자동 할당부터 이름 해석, 웹 접속까지. 브라우저에 주소를 치면 일어나는 일.',
      topo: {
        devices: [
          { type: 'pc', name: 'PC1', x: 120, y: 170, config: [] },
          { type: 'pc', name: 'PC2', x: 120, y: 410, config: [] },
          { type: 'switch', name: 'SW1', x: 340, y: 290, config: [] },
          { type: 'router', name: 'R1', x: 580, y: 290, config: [...ifc('Gi0/0', '192.168.1.1', M24), ...ifc('Gi0/1', '10.0.0.1', M24), 'ip dhcp excluded-address 192.168.1.1 192.168.1.9', 'ip dhcp pool LAN', ` network 192.168.1.0 ${M24}`, ' default-router 192.168.1.1', ' dns-server 10.0.0.10'] },
          { type: 'server', name: 'SRV1', x: 860, y: 290, config: [`ip 10.0.0.10 ${M24} 10.0.0.1`, 'service add 80', 'service add 22', 'dns add www.netlab.com 10.0.0.10'] },
        ],
        links: [['PC1', 'eth0', 'SW1', 'Fa0/1'], ['PC2', 'eth0', 'SW1', 'Fa0/2'], ['SW1', 'Fa0/8', 'R1', 'Gi0/0'], ['R1', 'Gi0/1', 'SRV1', 'eth0']],
      },
      guide: `
<h3>목표</h3><p>"브라우저에 www.netlab.com을 입력하면 무슨 일이 일어나나요?" — 네트워크 면접 최다 질문에 패킷 단위로 답할 수 있게 됩니다.</p>
<h3>실습</h3>
<ol>
<li><b>DHCP (DORA)</b>: PC1은 IP가 없습니다. 자동으로 받아옵니다.${run('PC1', 'ipconfig')}${run('PC1', 'ipconfig /renew')}Discover(브로드캐스트) → Offer → Request(브로드캐스트) → Ack 네 단계를 확인하세요.${run('PC1', 'ipconfig')}${run('R1', 'enable\nshow ip dhcp binding')}</li>
<li><b>DNS</b>: 이름을 IP로 바꿉니다 (UDP 53).${run('PC1', 'nslookup www.netlab.com')}</li>
<li><b>TCP + HTTP</b>: 웹 페이지를 요청합니다. 속도를 낮추고 보세요.${run('PC1', 'http www.netlab.com')}
순서: DNS 질의/응답 → <b>SYN → SYN+ACK → ACK</b> → HTTP GET → 응답 → ACK → <b>FIN → ACK → FIN → ACK</b></li>
<li>TCP 이벤트를 클릭해 <b>Sequence/Ack 번호</b>가 어떻게 증가하는지 따라가 보세요. (ACK 번호 = 상대가 다음에 보낼 Seq)</li>
<li>열린 포트와 닫힌 포트의 차이.${run('PC1', 'telnet 10.0.0.10 22')}${run('PC1', 'telnet 10.0.0.10 23')}닫힌 포트는 <b>RST</b>로 즉시 거절됩니다.</li>
<li>서버의 연결 상태.${run('SRV1', 'netstat')}</li>
</ol>
<h3>핵심 개념</h3>
<ul>
<li><b>DHCP는 브로드캐스트 기반</b>이라 라우터를 넘지 못합니다. 서버가 다른 대역에 있으면 DHCP Relay(ip helper-address)가 필요합니다.</li>
<li><b>TCP vs UDP</b>: TCP는 연결 수립·순서 보장·재전송(신뢰성), UDP는 그냥 보냄(빠름). DNS/DHCP는 UDP, HTTP/SSH는 TCP.</li>
<li><b>포트 번호</b>는 한 호스트 안의 여러 서비스를 구분합니다. 클라이언트는 임시 포트(49152~)를 씁니다.</li>
<li>3-way handshake의 목적: 양쪽의 <b>초기 순서번호(ISN) 교환</b>과 상대가 살아 있는지 확인.</li>
</ul>
<h3>더 해보기</h3>
<p>PC2도 IP를 받아 PC1과 다른 주소가 나오는지 확인하세요.${run('PC2', 'ipconfig /renew')}</p>`,
    },
    /* ------------------------------------------------------------------ 5 */
    {
      id: 'nat-acl', level: '중급', title: '5. NAT(PAT)와 ACL',
      summary: '사설 IP로 인터넷에 나가기, 그리고 특정 트래픽만 골라 막기.',
      topo: {
        devices: [
          { type: 'pc', name: 'PC1', x: 90, y: 170, config: [`ip 192.168.1.10 ${M24} 192.168.1.1`] },
          { type: 'pc', name: 'PC2', x: 90, y: 410, config: [`ip 192.168.1.20 ${M24} 192.168.1.1`] },
          { type: 'switch', name: 'SW1', x: 270, y: 290, config: [] },
          { type: 'router', name: 'R1', x: 460, y: 290, config: [...ifc('Gi0/0', '192.168.1.1', M24), ...ifc('Gi0/1', '203.0.113.1', M24), 'ip route 0.0.0.0 0.0.0.0 203.0.113.254'] },
          { type: 'router', name: 'ISP', x: 670, y: 290, config: [...ifc('Gi0/1', '203.0.113.254', M24), ...ifc('Gi0/0', '198.51.100.1', M24)] },
          { type: 'server', name: 'SRV1', x: 890, y: 290, config: [`ip 198.51.100.10 ${M24} 198.51.100.1`, 'service add 80'] },
        ],
        links: [['PC1', 'eth0', 'SW1', 'Fa0/1'], ['PC2', 'eth0', 'SW1', 'Fa0/2'], ['SW1', 'Fa0/8', 'R1', 'Gi0/0'], ['R1', 'Gi0/1', 'ISP', 'Gi0/1'], ['ISP', 'Gi0/0', 'SRV1', 'eth0']],
      },
      guide: `
<h3>목표</h3><p>사설 IP(192.168.x.x)가 인터넷에서 통하지 않는 이유를 확인하고, <b>PAT</b>로 해결한 뒤 <b>확장 ACL</b>로 트래픽을 제어합니다.</p>
<p>R1 = 우리 회사 경계 라우터, ISP = 인터넷(사설 대역으로 가는 경로가 없음), SRV1 = 인터넷의 웹 서버</p>
<h3>실습 A — NAT</h3>
<ol>
<li>NAT 없이 인터넷 서버로 ping → 실패.${run('PC1', 'ping 198.51.100.10')}요청은 서버에 도착하지만, ISP 라우터가 <b>192.168.1.10으로 돌아가는 길을 모릅니다</b>(사설 IP는 인터넷에서 라우팅되지 않음).</li>
<li>R1에 PAT를 설정합니다. ① 내부/외부 인터페이스 지정 ② 변환 대상(ACL 1) ③ 변환 규칙${run('R1', 'enable\nconfigure terminal\ninterface g0/0\nip nat inside\ninterface g0/1\nip nat outside\nexit\naccess-list 1 permit 192.168.1.0 0.0.0.255\nip nat inside source list 1 interface g0/1 overload\nend')}</li>
<li>다시 ping → 성공. NAT 이벤트(보라색)와 변환 테이블을 확인하세요.${run('PC1', 'ping 198.51.100.10')}${run('R1', 'show ip nat translations')}</li>
<li>R1→ISP 구간 패킷을 해부해 보면 출발지 IP가 <b>203.0.113.1</b>로 바뀌어 있습니다. PC2에서도 접속해 두 PC가 공인 IP 하나를 포트로 나눠 쓰는 것을 확인하세요.${run('PC2', 'http 198.51.100.10')}${run('R1', 'show ip nat translations')}</li>
</ol>
<h3>실습 B — ACL</h3>
<ol>
<li>정책: "<b>PC2는 웹 서버(HTTP)에 접속 금지, 그 외는 모두 허용</b>"${run('R1', 'configure terminal\naccess-list 100 deny tcp host 192.168.1.20 host 198.51.100.10 eq 80\naccess-list 100 permit ip any any\ninterface g0/0\nip access-group 100 in\nend')}</li>
<li>검증: PC2의 HTTP만 막히고 ping은 됩니다. PC1은 영향 없음.${run('PC2', 'http 198.51.100.10')}${run('PC2', 'ping 198.51.100.10')}${run('PC1', 'http 198.51.100.10')}${run('R1', 'show access-lists')}</li>
</ol>
<h3>핵심 개념</h3>
<ul>
<li><b>와일드카드 마스크</b>는 서브넷 마스크의 반대입니다. <code>0.0.0.255</code> = 앞 24비트는 일치해야 하고 뒤 8비트는 무엇이든.</li>
<li>ACL은 <b>위에서 아래로</b> 검사해 처음 일치한 줄에서 끝납니다. 맨 끝에는 보이지 않는 <b>deny any</b>가 있어서 <code>permit ip any any</code>를 빼먹으면 전부 막힙니다.</li>
<li>배치 원칙: <b>확장 ACL은 출발지 가까이</b>(쓸데없는 트래픽을 일찍 차단), 표준 ACL은 목적지 가까이.</li>
<li>ACL은 Stateless라서 돌아오는 패킷을 기억하지 못합니다 → 이를 개선한 것이 랩 6의 상태 기반 방화벽.</li>
</ul>`,
    },
    /* ------------------------------------------------------------------ 6 */
    {
      id: 'firewall', level: '중급', title: '6. 방화벽 정책과 DMZ',
      summary: '내부망 · DMZ · 외부 3구역. 최소 권한 원칙으로 정책을 설계합니다.',
      topo: {
        devices: [
          { type: 'pc', name: 'PC1', x: 130, y: 330, config: [`ip 192.168.1.10 ${M24} 192.168.1.1`] },
          { type: 'firewall', name: 'FW1', x: 500, y: 330, config: [...ifc('Gi0/0', '192.168.1.1', M24), ...ifc('Gi0/1', '172.16.0.1', M24), ...ifc('Gi0/2', '203.0.113.1', M24)] },
          { type: 'server', name: 'SRV1', x: 500, y: 100, config: [`ip 172.16.0.10 ${M24} 172.16.0.1`, 'service add 80', 'service add 22'] },
          { type: 'attacker', name: 'ATK1', x: 870, y: 330, config: [`ip 203.0.113.66 ${M24} 203.0.113.1`] },
        ],
        links: [['PC1', 'eth0', 'FW1', 'Gi0/0'], ['SRV1', 'eth0', 'FW1', 'Gi0/1'], ['ATK1', 'eth0', 'FW1', 'Gi0/2']],
      },
      guide: `
<h3>목표</h3><p>방화벽의 <b>기본 차단(default deny)</b>, <b>상태 기반 검사(Stateful Inspection)</b>, <b>DMZ</b> 설계를 실습합니다.</p>
<p>내부망(PC1, 192.168.1.0/24) · DMZ(웹 서버 SRV1, 172.16.0.10 — 80·22 포트 열림) · 외부(ATK1, 203.0.113.66)</p>
<h3>실습</h3>
<ol>
<li>아무 규칙도 없는 상태. 모든 통신이 막힙니다.${run('PC1', 'ping 172.16.0.10')}${run('FW1', 'enable\nshow firewall')}ACL과 달리 방화벽은 <b>조용히 버리기</b> 때문에 "도달 불가"가 아니라 "시간 초과"가 나옵니다.</li>
<li>규칙 1: 내부망은 어디든 나갈 수 있다.${run('FW1', 'configure terminal\nfirewall rule permit ip 192.168.1.0/24 any\nend')}${run('PC1', 'ping 172.16.0.10')}<b>돌아오는 응답을 허용하는 규칙은 만들지 않았는데도</b> 통신이 됩니다. 이벤트에서 "상태 테이블 일치 → 통과"를 찾아보세요.</li>
<li>규칙 2: 외부에서는 DMZ 웹 서버의 80 포트만 접속 가능.${run('FW1', 'configure terminal\nfirewall rule permit tcp any host 172.16.0.10 eq 80\nend\nshow firewall')}</li>
<li>외부 공격자 입장에서 검증합니다.${run('ATK1', 'http 172.16.0.10')}${run('ATK1', 'portscan 172.16.0.10')}80만 open, 나머지는 filtered. 22번(SSH)이 서버에서 열려 있어도 밖에서는 보이지 않습니다.${run('ATK1', 'ping 192.168.1.10')}내부망은 외부에서 전혀 접근할 수 없습니다.</li>
<li>DMZ 서버가 해킹당했다고 가정하면? 서버에서 내부망으로의 접근도 막혀 있습니다 → DMZ를 두는 이유.${run('SRV1', 'ping 192.168.1.10')}</li>
</ol>
<h3>핵심 개념</h3>
<ul>
<li><b>Stateless(ACL) vs Stateful(방화벽)</b>: ACL은 패킷마다 독립 검사, 방화벽은 연결(세션)을 기억해 응답을 자동 허용하고 세션 없는 수상한 패킷을 걸러냅니다.</li>
<li><b>최소 권한</b>: 기본은 전부 차단, 필요한 것만 구체적으로(출발지·목적지·포트) 허용.</li>
<li><b>DMZ</b>: 외부에 공개해야 하는 서버를 내부망과 분리된 구역에 둬서, 서버가 뚫려도 내부망으로 번지지 않게 합니다.</li>
<li>규칙은 순서가 중요합니다. 구체적인 규칙을 위에, 포괄적인 규칙을 아래에.</li>
</ul>
<h3>더 해보기</h3>
<p>"PC1만 서버에 SSH(22) 가능, 내부망의 나머지는 서버 SSH 금지" 정책을 직접 만들어 보세요. (힌트: 규칙 순서. <code>no firewall rule 1</code> 로 지우고 다시 넣기)</p>`,
    },
    /* ------------------------------------------------------------------ 7 */
    {
      id: 'arp-spoof', level: '보안', title: '7. [공격/방어] ARP 스푸핑 ↔ DAI',
      summary: '같은 LAN의 공격자가 중간자가 되어 통신을 엿봅니다. 스위치에서 막아 봅니다.',
      topo: {
        devices: [
          { type: 'pc', name: 'PC1', x: 130, y: 160, config: [] },
          { type: 'attacker', name: 'ATK1', x: 130, y: 430, config: [`ip 192.168.1.66 ${M24} 192.168.1.1`] },
          { type: 'switch', name: 'SW1', x: 390, y: 290, config: [] },
          { type: 'router', name: 'R1', x: 640, y: 290, config: [...ifc('Gi0/0', '192.168.1.1', M24), ...ifc('Gi0/1', '10.0.0.1', M24), 'ip dhcp excluded-address 192.168.1.1 192.168.1.9', 'ip dhcp excluded-address 192.168.1.66', 'ip dhcp pool LAN', ` network 192.168.1.0 ${M24}`, ' default-router 192.168.1.1'] },
          { type: 'server', name: 'SRV1', x: 880, y: 290, config: [`ip 10.0.0.10 ${M24} 10.0.0.1`, 'service add 80'] },
        ],
        links: [['PC1', 'eth0', 'SW1', 'Fa0/1'], ['ATK1', 'eth0', 'SW1', 'Fa0/2'], ['SW1', 'Fa0/8', 'R1', 'Gi0/0'], ['R1', 'Gi0/1', 'SRV1', 'eth0']],
      },
      guide: `
<h3>목표</h3><p>ARP에 인증이 없다는 약점을 이용한 <b>중간자 공격(MITM)</b>을 재현하고, <b>DHCP Snooping + DAI</b>로 방어합니다.</p>
<p class="warn">이 공격 기능은 시뮬레이터 안의 가상 장비에서만 동작합니다. 실제 네트워크에서 허가 없이 시도하면 불법입니다.</p>
<h3>1단계 — 정상 상태</h3>
<ol>
<li>PC1이 DHCP로 IP를 받고 웹 서버에 접속합니다.${run('PC1', 'ipconfig /renew')}${run('PC1', 'http 10.0.0.10')}${run('PC1', 'arp -a')}게이트웨이(192.168.1.1)의 MAC을 기억해 두세요.</li>
</ol>
<h3>2단계 — 공격</h3>
<ol>
<li>공격자가 PC1과 게이트웨이 사이에 끼어듭니다. (PC1의 IP는 보통 192.168.1.10)${run('ATK1', 'arpspoof 192.168.1.10 192.168.1.1')}</li>
<li>PC1의 ARP 캐시를 다시 봅니다. <b>게이트웨이의 MAC이 공격자의 MAC으로 바뀌었습니다.</b>${run('PC1', 'arp -a')}</li>
<li>PC1이 다시 웹에 접속합니다. 패킷이 <b>ATK1을 거쳐</b> 가는 것을 보세요. ATK1 터미널에는 HTTP 요청 내용이 그대로 찍힙니다.${run('PC1', 'http 10.0.0.10')}</li>
<li>탐지 단서: 경로에 홉이 하나 늘었습니다.${run('PC1', 'tracert 10.0.0.10')}</li>
<li>공격 중지.${run('ATK1', 'arpspoof stop')}</li>
</ol>
<h3>3단계 — 방어 (스위치)</h3>
<ol>
<li>DHCP Snooping으로 "누가 어떤 IP를 받았는지" 표를 만들고, DAI가 그 표와 다른 ARP를 버리게 합니다. 라우터 방향 포트(Fa0/8)는 신뢰 포트로 지정합니다.${run('SW1', 'enable\nconfigure terminal\nip dhcp snooping\nip dhcp snooping vlan 1\nip arp inspection vlan 1\ninterface fa0/8\nip dhcp snooping trust\nip arp inspection trust\nend')}</li>
<li>PC1이 IP를 다시 받아 바인딩 표에 등록되게 합니다.${run('PC1', 'ipconfig /renew')}${run('SW1', 'show ip dhcp snooping binding')}</li>
<li>다시 공격 → <b>스위치가 위조 ARP를 차단</b>합니다(🛡 이벤트).${run('ATK1', 'arpspoof 192.168.1.10 192.168.1.1')}${run('PC1', 'arp -a')}${run('PC1', 'http 10.0.0.10')}</li>
</ol>
<h3>핵심 개념</h3>
<ul>
<li>ARP는 <b>요청하지 않은 응답도 받아들이고</b>, 보낸 사람을 검증하지 않습니다. 1982년에 설계된 프로토콜의 한계입니다.</li>
<li>방어 계층: ① 스위치 <b>DAI</b>(근본 대책) ② 중요 서버·게이트웨이는 <b>정적 ARP</b>(<code>arp -s</code>) ③ 가로채여도 읽을 수 없게 <b>암호화</b>(HTTPS, SSH, VPN) ④ ARP 변경 모니터링(arpwatch 등)</li>
<li>DAI는 DHCP Snooping 바인딩 표에 의존합니다. 고정 IP 장비는 <code>ip source binding</code>으로 직접 등록하거나 포트를 trust로 둡니다.</li>
</ul>`,
    },
    /* ------------------------------------------------------------------ 8 */
    {
      id: 'mac-flood', level: '보안', title: '8. [공격/방어] MAC 플러딩 ↔ Port Security',
      summary: '스위치의 MAC 테이블을 넘치게 해 허브처럼 만들고 도청합니다.',
      topo: {
        devices: [
          { type: 'pc', name: 'PC1', x: 150, y: 140, config: [`ip 192.168.1.10 ${M24}`] },
          { type: 'pc', name: 'PC2', x: 850, y: 140, config: [`ip 192.168.1.20 ${M24}`] },
          { type: 'switch', name: 'SW1', x: 500, y: 250, config: [] },
          { type: 'attacker', name: 'ATK1', x: 500, y: 470, config: [`ip 192.168.1.66 ${M24}`] },
        ],
        links: [['PC1', 'eth0', 'SW1', 'Fa0/1'], ['PC2', 'eth0', 'SW1', 'Fa0/2'], ['ATK1', 'eth0', 'SW1', 'Fa0/3']],
      },
      guide: `
<h3>목표</h3><p>스위치는 원래 필요한 포트로만 프레임을 보내 도청이 어렵습니다. <b>MAC 테이블(CAM) 용량의 한계</b>를 이용해 이를 무력화하고, <b>Port Security</b>로 막습니다.</p>
<p class="warn">시뮬레이터 내부 전용 학습 기능입니다.</p>
<h3>1단계 — 공격</h3>
<ol>
<li>공격자가 무작위 출발지 MAC으로 프레임을 쏟아붓습니다. (이 스위치의 테이블 크기는 학습용으로 32개)${run('ATK1', 'macflood 40')}${run('SW1', 'enable\nshow mac address-table')}테이블이 가짜 MAC으로 가득 찼습니다.</li>
<li>이제 PC1이 PC2와 통신합니다.${run('PC1', 'ping -n 2 192.168.1.20')}스위치가 PC1·PC2의 MAC을 학습하지 못해 <b>모든 프레임을 플러딩</b>합니다. ATK1 터미널에 🕵 [도청] 줄이 찍히는지 확인하세요.</li>
</ol>
<h3>2단계 — 방어</h3>
<ol>
<li>테이블을 비우고, 사용자 포트에 Port Security를 겁니다(포트당 MAC 최대 2개, 위반 시 포트 차단).${run('SW1', 'clear mac address-table\nconfigure terminal\ninterface range fa0/1-3\nswitchport port-security\nswitchport port-security maximum 2\nswitchport port-security violation shutdown\nend')}</li>
<li>다시 공격 → 세 번째 MAC이 나타나는 순간 <b>포트가 err-disabled</b>로 차단됩니다(케이블 양 끝이 빨간색).${run('ATK1', 'macflood 40')}${run('SW1', 'show port-security\nshow interfaces status')}</li>
<li>PC1↔PC2 통신은 정상이고 도청도 되지 않습니다.${run('PC1', 'ping -n 2 192.168.1.20')}</li>
<li>(참고) 관리자가 원인을 제거한 뒤 포트를 복구하는 방법:${run('SW1', 'configure terminal\ninterface fa0/3\nshutdown\nno shutdown\nend')}</li>
</ol>
<h3>핵심 개념</h3>
<ul>
<li>스위치의 "모르면 플러딩" 동작은 정상 기능이지만 공격에 악용됩니다(fail-open).</li>
<li>Port Security 위반 모드: <b>shutdown</b>(포트 차단, 기본) / <b>restrict</b>(초과 MAC만 폐기 + 로그) / <b>protect</b>(조용히 폐기).</li>
<li>사용하지 않는 포트는 <code>shutdown</code>해 두는 것이 스위치 보안의 기본입니다.</li>
</ul>`,
    },
    /* ------------------------------------------------------------------ 9 */
    {
      id: 'dhcp-attack', level: '보안', title: '9. [공격/방어] DHCP 고갈·가짜 서버 ↔ DHCP Snooping',
      summary: '주소 풀을 비우고 가짜 DHCP 서버로 피해자의 게이트웨이를 가로챕니다.',
      topo: {
        devices: [
          { type: 'pc', name: 'PC1', x: 130, y: 160, config: [] },
          { type: 'attacker', name: 'ATK1', x: 130, y: 430, config: ['ip 192.168.1.14 255.255.255.240 192.168.1.1'] },
          { type: 'switch', name: 'SW1', x: 390, y: 290, config: [] },
          { type: 'router', name: 'R1', x: 640, y: 290, config: [...ifc('Gi0/0', '192.168.1.1', '255.255.255.240'), ...ifc('Gi0/1', '10.0.0.1', M24), 'ip dhcp excluded-address 192.168.1.14', 'ip dhcp pool LAN', ' network 192.168.1.0 255.255.255.240', ' default-router 192.168.1.1'] },
          { type: 'server', name: 'SRV1', x: 880, y: 290, config: [`ip 10.0.0.10 ${M24} 10.0.0.1`, 'service add 80'] },
        ],
        links: [['PC1', 'eth0', 'SW1', 'Fa0/1'], ['ATK1', 'eth0', 'SW1', 'Fa0/2'], ['SW1', 'Fa0/8', 'R1', 'Gi0/0'], ['R1', 'Gi0/1', 'SRV1', 'eth0']],
      },
      guide: `
<h3>목표</h3><p>DHCP도 ARP처럼 <b>인증이 없습니다</b>. 주소 풀 고갈(Starvation)과 가짜 서버(Rogue DHCP) 공격을 재현하고 <b>DHCP Snooping</b>으로 막습니다.</p>
<p>이 랩의 DHCP 풀은 192.168.1.0/28 (호스트 12개)로 작게 잡았습니다.</p>
<p class="warn">시뮬레이터 내부 전용 학습 기능입니다.</p>
<h3>1단계 — 정상 상태</h3>
<ol><li>${run('PC1', 'ipconfig /renew')}${run('R1', 'enable\nshow ip dhcp binding')}</li></ol>
<h3>2단계 — 공격</h3>
<ol>
<li>가짜 MAC으로 주소를 모두 받아갑니다.${run('ATK1', 'dhcpstarve 20')}${run('R1', 'show ip dhcp binding')}풀이 가득 찼습니다.</li>
<li>가짜 DHCP 서버를 켭니다.${run('ATK1', 'dhcprogue on')}</li>
<li>PC1이 IP를 다시 받습니다(재부팅했다고 가정).${run('PC1', 'ipconfig /renew')}${run('PC1', 'ipconfig')}<b>게이트웨이가 공격자(192.168.1.14)</b>로 설정되었습니다.</li>
<li>PC1의 외부 통신은 전부 공격자를 거칩니다.${run('PC1', 'http 10.0.0.10')}</li>
</ol>
<h3>3단계 — 방어</h3>
<ol>
<li>가짜 서버를 끄지 않은 채로 방어해 봅니다. 서버의 임대를 초기화하고 스위치에 DHCP Snooping을 설정합니다.${run('R1', 'clear ip dhcp binding *')}${run('SW1', 'enable\nconfigure terminal\nip dhcp snooping\nip dhcp snooping vlan 1\ninterface fa0/8\nip dhcp snooping trust\ninterface range fa0/1-7\nip dhcp snooping limit rate 5\nswitchport port-security\nswitchport port-security maximum 2\nend')}</li>
<li>PC1이 다시 요청 → 공격자의 Offer는 스위치에서 차단되고(🛡), 진짜 서버의 Offer만 도착합니다.${run('PC1', 'ipconfig /renew')}${run('PC1', 'ipconfig')}</li>
<li>고갈 공격도 다시 시도 → 포트가 차단됩니다.${run('ATK1', 'dhcpstarve 20')}${run('SW1', 'show interfaces status')}</li>
</ol>
<h3>핵심 개념</h3>
<ul>
<li><b>DHCP Snooping</b>: 포트를 trust(서버 방향)/untrust(사용자 방향)로 나누고, untrust 포트에서 오는 서버 메시지(Offer/Ack)를 버립니다.</li>
<li>Snooping이 만드는 <b>바인딩 표(IP–MAC–포트)</b>는 DAI(랩 7)와 IP Source Guard의 기반이 됩니다. L2 보안 3종 세트.</li>
<li>가짜 DHCP는 악의가 없어도 생깁니다. 누군가 사무실에 가정용 공유기를 꽂으면 똑같은 장애가 발생합니다.</li>
</ul>`,
    },
    /* ----------------------------------------------------------------- 10 */
    {
      id: 'syn-flood', level: '보안', title: '10. [공격/방어] 포트 스캔 · SYN Flood ↔ 방화벽',
      summary: '정찰부터 서비스 거부 공격까지. 방화벽과 SYN 쿠키로 서버를 지킵니다.',
      topo: {
        devices: [
          { type: 'attacker', name: 'ATK1', x: 110, y: 290, config: [`ip 203.0.113.66 ${M24} 203.0.113.1`] },
          { type: 'firewall', name: 'FW1', x: 360, y: 290, config: [...ifc('Gi0/0', '203.0.113.1', M24), ...ifc('Gi0/1', '10.0.0.1', M24), 'firewall default permit'] },
          { type: 'switch', name: 'SW1', x: 600, y: 290, config: [] },
          { type: 'server', name: 'SRV1', x: 860, y: 160, config: [`ip 10.0.0.10 ${M24} 10.0.0.1`, 'service add 80', 'service add 22'] },
          { type: 'pc', name: 'PC1', x: 860, y: 430, config: [`ip 10.0.0.20 ${M24} 10.0.0.1`] },
        ],
        links: [['ATK1', 'eth0', 'FW1', 'Gi0/0'], ['FW1', 'Gi0/1', 'SW1', 'Fa0/8'], ['SW1', 'Fa0/1', 'SRV1', 'eth0'], ['SW1', 'Fa0/2', 'PC1', 'eth0']],
      },
      guide: `
<h3>목표</h3><p>공격자의 전형적인 순서 — <b>정찰(스캔) → 공격(DoS)</b> — 를 따라가 보고, 각 단계를 방화벽과 서버 설정으로 막습니다.</p>
<p>FW1은 처음에 <code>default permit</code>(전부 허용 = 사실상 방화벽 없음) 상태입니다.</p>
<p class="warn">시뮬레이터 내부 전용 학습 기능입니다.</p>
<h3>1단계 — 정찰: 포트 스캔</h3>
<ol><li>${run('ATK1', 'portscan 10.0.0.10')}22(SSH)와 80(HTTP)이 열려 있음이 드러납니다. 닫힌 포트는 RST로 응답하므로 "서버가 살아 있다"는 정보도 줍니다.</li></ol>
<h3>2단계 — SYN Flood</h3>
<ol>
<li>출발지 IP를 위조한 SYN을 쏟아붓습니다.${run('ATK1', 'synflood 10.0.0.10 80 20')}</li>
<li>서버 상태를 봅니다. half-open 연결이 백로그(8개)를 가득 채웠습니다.${run('SRV1', 'netstat')}</li>
<li><b>30초 안에</b> 정상 사용자가 접속을 시도합니다 → 시간 초과.${run('PC1', 'http 10.0.0.10')}이벤트에서 "⚠ SYN 백로그 가득"을 찾아보세요.</li>
</ol>
<h3>3단계 — 방어</h3>
<ol>
<li><b>방화벽</b>: 기본 차단으로 바꾸고, 웹(80)만 허용하며, SYN 속도를 제한합니다.${run('FW1', 'enable\nconfigure terminal\nfirewall default deny\nfirewall rule permit tcp any host 10.0.0.10 eq 80\nfirewall syn-limit 5\nend\nshow firewall')}</li>
<li><b>서버</b>: SYN 쿠키를 켭니다(백로그를 쓰지 않고 연결 검증).${run('SRV1', 'syn-cookies on')}</li>
<li>다시 스캔 → 80만 보이고 나머지는 filtered.${run('ATK1', 'portscan 10.0.0.10')}</li>
<li>다시 SYN Flood → 대부분 방화벽에서 버려지고(🧱), 통과한 것도 서버 메모리를 차지하지 못합니다.${run('ATK1', 'synflood 10.0.0.10 80 20')}${run('SRV1', 'netstat')}${run('PC1', 'http 10.0.0.10')}</li>
</ol>
<h3>핵심 개념</h3>
<ul>
<li><b>SYN Flood</b>는 3-way handshake의 구조적 약점(서버가 먼저 자원을 할당)을 노립니다. 출발지를 위조하므로 IP 차단만으로는 막기 어렵습니다.</li>
<li><b>SYN 쿠키</b>: 서버가 상태를 저장하는 대신 ISN에 검증 정보를 인코딩 → 마지막 ACK가 올바를 때만 연결 생성.</li>
<li><b>심층 방어(Defense in Depth)</b>: 방화벽(경계) + 서버 설정(호스트) + 모니터링. 하나가 뚫려도 다음 계층이 막습니다.</li>
<li>포트 스캔 결과의 open / closed / <b>filtered</b> 차이를 설명할 수 있어야 합니다.</li>
<li>실무에서는 여기에 IPS, DDoS 방어 서비스(스크러빙 센터), Anycast/CDN 등이 더해집니다.</li>
</ul>`,
    },
  ];
})(typeof window !== 'undefined' ? window : globalThis);
