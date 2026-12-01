/* NetLab 엔진 자동 테스트 — tests/index.html 을 열면 실행됩니다 (UI 없이 엔진만 검증) */
(function (g) {
  'use strict';
  const NL = g.NL, results = [];
  function lab(id) {
    const sim = new NL.Sim();
    sim.import(NL.clone(NL.labs.find((l) => l.id === id).topo));
    const d = (n) => sim.dev(n);
    // 명령 실행 후 모든 사건을 끝까지 처리하고, 그 명령이 만든 터미널 출력만 돌려줍니다
    const run = (name, cmds) => {
      const dev = d(name), from = dev.term.length;
      if (dev.cli) dev.cli.mode = 'priv';
      cmds.split('\n').forEach((c) => dev.exec(c.trim()));
      sim.runAll();
      return dev.term.slice(from).join('\n');
    };
    return { sim, d, run };
  }
  function test(name, fn) {
    const checks = [];
    const ok = (cond, msg) => checks.push({ ok: !!cond, msg });
    try { fn(ok); } catch (e) { checks.push({ ok: false, msg: '예외: ' + (e.stack || e.message || JSON.stringify(e)) }); }
    results.push({ name, checks, pass: checks.every((c) => c.ok) });
  }
  const has = (s, sub) => s.indexOf(sub) >= 0;

  test('랩1 ARP/Ping', (ok) => {
    const { d, run, sim } = lab('arp-ping');
    const out = run('PC1', 'ping 192.168.1.20');
    ok(has(out, '받음 = 4'), 'ping 4/4 성공: ' + out);
    ok(d('PC1').arp.get('192.168.1.20').mac === d('PC2').if0.mac, 'PC1 ARP 캐시에 PC2 MAC');
    ok(d('SW1').mac.size === 2, 'SW1 MAC 테이블 2개 (PC3는 송신한 적 없음): ' + d('SW1').mac.size);
    ok(sim.events.some((e) => e.dev === 'PC3' && e.kind === 'ARP' && e.dir === 'drop'), 'PC3는 ARP 브로드캐스트를 받고 무시');
    ok(has(run('PC1', 'ping 192.168.9.9'), '경로가 없습니다'), '다른 대역 + 게이트웨이 없음 → 경로 없음');
    ok(has(run('PC1', 'ping -n 1 192.168.1.99'), '연결할 수 없습니다'), '없는 호스트 → ARP 실패');
  });

  test('랩2 라우팅', (ok) => {
    const { run } = lab('routing');
    ok(has(run('PC1', 'ping 192.168.2.10'), '받음 = 0'), '복귀 경로 없음 → 실패');
    run('R2', 'configure terminal\nip route 192.168.1.0 255.255.255.0 10.0.0.1\nend');
    const out = run('PC1', 'ping 192.168.2.10');
    ok(has(out, '받음 = 4') && has(out, 'TTL=126'), '경로 추가 후 성공, TTL 128-2=126: ' + out);
    const tr = run('PC1', 'tracert 192.168.2.10');
    ok(has(tr, '192.168.1.1') && has(tr, '10.0.0.2') && has(tr, '목적지 도착'), 'tracert 3홉: ' + tr);
    ok(has(run('R1', 'show ip route'), 'S     192.168.2.0/24 [1/0] via 10.0.0.2'), 'show ip route');
    ok(has(run('R1', 'sh ip int br'), 'Gi0/2         unassigned        administratively down'), '축약 명령 sh ip int br');
  });

  test('랩3 VLAN', (ok) => {
    const { run, sim } = lab('vlan');
    ok(has(run('PC1', 'ping 192.168.10.13'), '받음 = 4'), '같은 VLAN (트렁크 경유) 성공');
    ok(sim.events.some((e) => e.frame && e.frame.vlan === 10), '트렁크 구간에 802.1Q 태그 10');
    ok(!sim.events.some((e) => e.dev === 'PC2' || e.dev === 'PC4'), 'VLAN 20 PC들은 브로드캐스트를 받지 않음');
    ok(has(run('PC1', 'ping -n 2 192.168.20.12'), '받음 = 0'), '라우터 설정 전 VLAN 간 통신 실패');
    run('R1', 'configure terminal\ninterface g0/0\nno shutdown\ninterface g0/0.10\nencapsulation dot1Q 10\nip address 192.168.10.1 255.255.255.0\ninterface g0/0.20\nencapsulation dot1Q 20\nip address 192.168.20.1 255.255.255.0\nend');
    ok(has(run('PC1', 'ping 192.168.20.12'), '받음 = 4'), 'Router-on-a-stick 후 성공');
    run('SW1', 'configure terminal\ninterface fa0/8\nswitchport trunk allowed vlan 10\nend');
    ok(has(run('PC2', 'ping -n 2 192.168.20.14'), '받음 = 0'), '트렁크에서 VLAN 20 제외 → 실패');
  });

  test('랩4 DHCP/DNS/TCP', (ok) => {
    const { d, run, sim } = lab('dhcp-dns-tcp');
    run('PC1', 'ipconfig /renew');
    ok(d('PC1').if0.ip === '192.168.1.10' && d('PC1').gw === '192.168.1.1' && d('PC1').dns === '10.0.0.10', 'DHCP로 .10 할당: ' + d('PC1').if0.ip);
    run('PC2', 'ipconfig /renew');
    ok(d('PC2').if0.ip === '192.168.1.11', 'PC2는 다른 주소: ' + d('PC2').if0.ip);
    ok(has(run('PC1', 'nslookup www.netlab.com'), '주소: 10.0.0.10'), 'DNS 조회');
    const out = run('PC1', 'http www.netlab.com');
    ok(has(out, '200 OK') && has(out, '4-way handshake 완료'), 'HTTP 요청/응답/정상 종료: ' + out);
    const flags = sim.events.filter((e) => e.dev === 'PC1' && e.kind === 'TCP' && e.dir === 'tx').map((e) => NL.flags(e.frame.payload.payload.flags).join('+'));
    ok(flags.join(' ') === 'SYN ACK ACK+PSH ACK ACK+FIN ACK', '클라이언트 TCP 순서: ' + flags.join(' '));
    ok(d('PC1').conns.size === 0 && d('SRV1').conns.size === 0, '양쪽 연결 정리됨');
    ok(has(run('PC1', 'telnet 10.0.0.10 22'), '열림'), '22 열림');
    ok(has(run('PC1', 'telnet 10.0.0.10 23'), '닫힘'), '23 닫힘(RST)');
  });

  test('랩5 NAT/ACL', (ok) => {
    const { d, run, sim } = lab('nat-acl');
    ok(has(run('PC1', 'ping -n 2 198.51.100.10'), '받음 = 0'), 'NAT 없이는 실패');
    run('R1', 'configure terminal\ninterface g0/0\nip nat inside\ninterface g0/1\nip nat outside\nexit\naccess-list 1 permit 192.168.1.0 0.0.0.255\nip nat inside source list 1 interface g0/1 overload\nend');
    ok(has(run('PC1', 'ping 198.51.100.10'), '받음 = 4'), 'PAT 후 성공');
    ok(sim.events.some((e) => e.dev === 'SRV1' && e.frame && e.frame.payload.src === '203.0.113.1'), '서버가 보는 출발지는 공인 IP');
    ok(has(run('PC2', 'http 198.51.100.10'), '200 OK'), 'PC2 HTTP (TCP PAT)');
    ok(d('R1').nat.table.length >= 2, 'NAT 테이블 항목: ' + d('R1').nat.table.length);
    ok(has(run('PC1', 'tracert 198.51.100.10'), '목적지 도착'), 'NAT 너머 tracert');
    run('R1', 'configure terminal\naccess-list 100 deny tcp host 192.168.1.20 host 198.51.100.10 eq 80\naccess-list 100 permit ip any any\ninterface g0/0\nip access-group 100 in\nend');
    ok(has(run('PC2', 'http 198.51.100.10'), '관리상 차단'), 'ACL: PC2 HTTP 차단');
    ok(has(run('PC2', 'ping -n 2 198.51.100.10'), '받음 = 2'), 'ACL: PC2 ping 허용');
    ok(has(run('PC1', 'http 198.51.100.10'), '200 OK'), 'ACL: PC1 HTTP 허용');
  });

  test('랩6 방화벽/DMZ', (ok) => {
    const { run } = lab('firewall');
    ok(has(run('PC1', 'ping -n 2 172.16.0.10'), '받음 = 0'), '기본 차단');
    run('FW1', 'configure terminal\nfirewall rule permit ip 192.168.1.0/24 any\nend');
    ok(has(run('PC1', 'ping -n 2 172.16.0.10'), '받음 = 2'), '내부→DMZ 허용 (응답은 상태 테이블)');
    run('FW1', 'configure terminal\nfirewall rule permit tcp any host 172.16.0.10 eq 80\nend');
    ok(has(run('ATK1', 'http 172.16.0.10'), '200 OK'), '외부→DMZ 80 허용');
    const sc = run('ATK1', 'portscan 172.16.0.10');
    ok(/80\/tcp\s+open/.test(sc) && /22\/tcp\s+filtered/.test(sc), '스캔: 80 open, 22 filtered: ' + sc);
    ok(has(run('ATK1', 'ping -n 1 192.168.1.10'), '받음 = 0'), '외부→내부 차단');
    ok(has(run('SRV1', 'ping -n 1 192.168.1.10'), '받음 = 0'), 'DMZ→내부 차단');
  });

  test('랩7 ARP 스푸핑/DAI', (ok) => {
    const { d, run } = lab('arp-spoof');
    run('PC1', 'ipconfig /renew');
    ok(d('PC1').if0.ip === '192.168.1.10', 'PC1 DHCP .10');
    ok(has(run('PC1', 'http 10.0.0.10'), '200 OK'), '정상 접속');
    const gwMac = d('R1').iface('Gi0/0').mac, atkMac = d('ATK1').if0.mac;
    run('ATK1', 'arpspoof 192.168.1.10 192.168.1.1');
    ok(d('PC1').arp.get('192.168.1.1').mac === atkMac, 'PC1의 게이트웨이 MAC이 공격자로 변조됨');
    const from = d('ATK1').term.length;
    ok(has(run('PC1', 'http 10.0.0.10'), '200 OK'), '피해자 통신은 여전히 정상');
    ok(has(d('ATK1').term.slice(from).join('\n'), 'GET / HTTP/1.1'), '공격자가 HTTP 요청 내용을 가로챔');
    run('ATK1', 'arpspoof stop');
    ok(d('PC1').arp.get('192.168.1.1').mac === gwMac, 'stop 후 복구');
    run('SW1', 'configure terminal\nip dhcp snooping\nip dhcp snooping vlan 1\nip arp inspection vlan 1\ninterface fa0/8\nip dhcp snooping trust\nip arp inspection trust\nend');
    run('PC1', 'ipconfig /renew');
    ok(d('SW1').snoop.bindings.length === 1, 'Snooping 바인딩 생성');
    run('ATK1', 'arpspoof 192.168.1.10 192.168.1.1');
    ok(has(run('PC1', 'http 10.0.0.10'), '200 OK'), 'DAI 적용 후에도 정상 통신');
    ok(d('PC1').arp.get('192.168.1.1').mac === gwMac, 'DAI가 위조 ARP 차단 → 캐시 정상');
  });

  test('랩8 MAC 플러딩/Port Security', (ok) => {
    const { d, run } = lab('mac-flood');
    run('ATK1', 'macflood 40');
    ok(d('SW1').mac.size === 32, 'CAM 가득: ' + d('SW1').mac.size);
    let from = d('ATK1').term.length;
    run('PC1', 'ping -n 2 192.168.1.20');
    ok(has(d('ATK1').term.slice(from).join('\n'), '[도청]'), '플러딩된 프레임을 공격자가 도청');
    run('SW1', 'clear mac address-table\nconfigure terminal\ninterface range fa0/1-3\nswitchport port-security\nswitchport port-security maximum 2\nend');
    run('ATK1', 'macflood 40');
    ok(d('SW1').port('Fa0/3').errDisabled, '공격자 포트 err-disabled');
    from = d('ATK1').term.length;
    ok(has(run('PC1', 'ping -n 2 192.168.1.20'), '받음 = 2'), '정상 통신 유지');
    ok(!has(d('ATK1').term.slice(from).join('\n'), '[도청]'), '도청 불가');
    run('SW1', 'configure terminal\ninterface fa0/3\nshutdown\nno shutdown\nend');
    ok(!d('SW1').port('Fa0/3').errDisabled, '포트 복구');
  });

  test('랩9 DHCP 공격/Snooping', (ok) => {
    const { d, run } = lab('dhcp-attack');
    run('PC1', 'ipconfig /renew');
    ok(d('PC1').gw === '192.168.1.1', '정상 DHCP');
    run('ATK1', 'dhcpstarve 20');
    ok(Object.keys(d('R1').pools[0].leases).length === 12, '풀 고갈 (12/12): ' + Object.keys(d('R1').pools[0].leases).length);
    run('ATK1', 'dhcprogue on');
    run('PC1', 'ipconfig /renew');
    ok(d('PC1').gw === '192.168.1.14', '가짜 DHCP로 게이트웨이=공격자: ' + d('PC1').gw);
    ok(has(run('PC1', 'http 10.0.0.10'), '200 OK'), '공격자 경유 통신');
    run('R1', 'clear ip dhcp binding *');
    run('SW1', 'configure terminal\nip dhcp snooping\nip dhcp snooping vlan 1\ninterface fa0/8\nip dhcp snooping trust\ninterface range fa0/1-7\nip dhcp snooping limit rate 5\nswitchport port-security\nswitchport port-security maximum 2\nend');
    run('PC1', 'ipconfig /renew');
    ok(d('PC1').gw === '192.168.1.1', 'Snooping 후 진짜 서버 설정 수신: ' + d('PC1').gw);
    run('ATK1', 'dhcpstarve 20');
    ok(d('SW1').port('Fa0/2').errDisabled, '고갈 공격 포트 차단');
    ok(Object.keys(d('R1').pools[0].leases).length <= 3, '풀 보호됨: ' + Object.keys(d('R1').pools[0].leases).length);
  });

  test('랩10 스캔/SYN Flood/방화벽', (ok) => {
    const { d, run, sim } = lab('syn-flood');
    const sc = run('ATK1', 'portscan 10.0.0.10');
    ok(/22\/tcp\s+open/.test(sc) && /80\/tcp\s+open/.test(sc) && /23\/tcp\s+closed/.test(sc), '방화벽 없음: 22·80 open, 23 closed');
    // SYN Flood 직후(30초 타이머 만료 전) 상태를 보기 위해 시간을 조금만 진행
    d('ATK1').exec('synflood 10.0.0.10 80 20'); sim.advanceTo(sim.time + 200);
    ok([...d('SRV1').conns.values()].filter((c) => c.state === 'SYN_RCVD').length === 8, '백로그 가득 (8)');
    d('PC1').exec('http 10.0.0.10'); sim.advanceTo(sim.time + 4000);
    ok(has(d('PC1').term.join('\n'), '연결 시간 초과'), '정상 사용자 접속 실패');
    sim.runAll();
    ok(d('SRV1').conns.size === 0, '30초 후 half-open 만료');
    run('FW1', 'configure terminal\nfirewall default deny\nfirewall rule permit tcp any host 10.0.0.10 eq 80\nfirewall syn-limit 5\nend');
    run('SRV1', 'syn-cookies on');
    const sc2 = run('ATK1', 'portscan 10.0.0.10');
    ok(/80\/tcp\s+open/.test(sc2) && /22\/tcp\s+filtered/.test(sc2), '방화벽 후: 22 filtered');
    sim.advanceTo(sim.time + 2000);
    d('ATK1').exec('synflood 10.0.0.10 80 20'); sim.advanceTo(sim.time + 200);
    ok(d('SRV1').conns.size === 0 && d('FW1').fw.dropped >= 15, 'SYN 제한 + 쿠키: 서버 상태 0, 방화벽 차단 ' + d('FW1').fw.dropped);
    sim.advanceTo(sim.time + 1500);
    d('PC1').exec('http 10.0.0.10'); sim.runAll();
    ok(has(d('PC1').term.join('\n'), '200 OK'), 'SYN 쿠키 상태에서 정상 접속');
  });

  test('저장/불러오기 왕복', (ok) => {
    NL.labs.forEach((l) => {
      const a = new NL.Sim(); a.import(NL.clone(l.topo));
      const x = a.export(), b = new NL.Sim(); b.import(NL.clone(x));
      ok(JSON.stringify(b.export()) === JSON.stringify(x), l.id);
    });
  });

  g.NL_TEST = results;
  if (typeof document !== 'undefined' && document.getElementById('out')) {
    const pass = results.filter((r) => r.pass).length;
    document.getElementById('out').innerHTML = `<h2>${pass === results.length ? '✅' : '❌'} ${pass} / ${results.length} 통과</h2>` + results.map((r) =>
      `<h3>${r.pass ? '✅' : '❌'} ${r.name}</h3><ul>${r.checks.map((c) => `<li class="${c.ok ? 'ok' : 'bad'}">${c.ok ? '✓' : '✗'} ${String(c.msg).replace(/</g, '&lt;')}</li>`).join('')}</ul>`).join('');
  }
})(typeof window !== 'undefined' ? window : globalThis);
