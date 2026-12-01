/* NetLab L2 스위치 — MAC 학습, VLAN/트렁크, Port Security, DHCP Snooping, DAI */
(function (g) {
  'use strict';
  const NL = g.NL;

  class Switch extends NL.Device {
    constructor(sim, type, name, x, y) {
      super(sim, type, name, x, y);
      for (let i = 1; i <= 8; i++) {
        const p = this.addPort('Fa0/' + i);
        Object.assign(p, { mode: 'access', vlan: 1, allowed: null, ps: { on: false, max: 1, violation: 'shutdown', macs: [], count: 0 }, dhcpTrust: false, arpTrust: false, dhcpRate: 0, dhcpHist: [] });
      }
      this.vlans = new Map([[1, 'default']]);
      this.mac = new Map(); this.camSize = 32; this.camWarned = false;
      this.snoop = { on: false, vlans: [], bindings: [] };
      this.daiVlans = []; this.staticBind = [];
      this.cli = { mode: 'user', ifs: [], vlan: null };
    }
    prompt() { return NL.iosPrompt(this) + ' '; }
    exec(line) { NL.iosExec(this, line); }

    /* ----- 프레임 처리 ----- */
    errDisable(port, why) {
      port.errDisabled = true;
      for (const [k, e] of this.mac) if (e.port === port) this.mac.delete(k);
      this.ev('SEC', 'drop', `🛡 ${port.name} 포트 err-disabled (차단됨)`, why + ' 포트가 자동으로 비활성화되었습니다. 복구하려면 해당 인터페이스에서 shutdown 후 no shutdown 을 입력하세요.');
    }
    receive(port, frame) {
      if (port.shutdown || port.errDisabled) return;
      frame._hops = (frame._hops || 0) + 1;
      if (frame._hops > 16) {
        return this.ev('L2', 'drop', '⚠ 브로드캐스트 스톰 — 프레임 강제 폐기', '같은 프레임이 스위치를 16번 넘게 돌았습니다. 스위치끼리 케이블이 고리(루프) 모양으로 연결되면 브로드캐스트가 끝없이 순환·증폭됩니다. L2 프레임에는 TTL이 없기 때문입니다. 실제 장비는 STP(스패닝 트리)로 고리의 한 포트를 막아 이를 방지합니다. (이 시뮬레이터는 STP 대신 홉 수 제한으로 멈춥니다)', frame);
      }
      let vlan;
      if (port.mode === 'access') {
        if (frame.vlan != null) return this.ev('L2', 'drop', `${port.name}: 태그된 프레임 폐기 (액세스 포트)`, '액세스 포트는 802.1Q 태그가 없는 프레임만 받습니다. 상대가 트렁크라면 이쪽도 switchport mode trunk 로 맞춰야 합니다.', frame);
        vlan = port.vlan;
      } else {
        vlan = frame.vlan == null ? 1 : frame.vlan;
        if (port.allowed && !port.allowed.includes(vlan)) return this.ev('L2', 'drop', `${port.name}: VLAN ${vlan}은 트렁크 허용 목록에 없음 → 폐기`, 'switchport trunk allowed vlan 설정을 확인하세요.', frame);
      }
      if (!this.vlans.has(vlan)) return this.ev('L2', 'drop', `${port.name}: VLAN ${vlan}이 이 스위치에 없음 → 폐기`, `트렁크로 넘어온 VLAN이라도 스위치에 해당 VLAN이 만들어져 있어야 전달됩니다. (config)# vlan ${vlan} 으로 생성하세요.`, frame);
      const notes = [`${port.name}로 수신 (VLAN ${vlan}${port.mode === 'trunk' ? ', 트렁크' : ''}).`];

      /* Port Security */
      const ps = port.ps;
      if (ps.on && !ps.macs.includes(frame.src)) {
        if (ps.macs.length < ps.max) ps.macs.push(frame.src);
        else {
          ps.count++;
          const why = `Port Security 위반: ${port.name}에는 MAC 주소를 최대 ${ps.max}개까지만 허용하는데, 새로운 출발지 MAC ${frame.src}이 나타났습니다. MAC 플러딩 공격이나 무단 허브/공유기 연결을 막는 기능입니다.`;
          if (ps.violation === 'shutdown') return this.errDisable(port, why);
          return this.ev('SEC', 'drop', `🛡 Port Security: ${port.name}에서 허용되지 않은 MAC ${frame.src} 폐기 (${ps.violation})`, why, frame);
        }
      }
      /* DHCP Snooping */
      const dh = frame.type === 'IPv4' && frame.payload.proto === 'UDP' && frame.payload.payload.data && frame.payload.payload.data.app === 'DHCP' ? frame.payload.payload.data : null;
      if (dh && this.snoop.on && this.snoop.vlans.includes(vlan)) {
        const server = ['OFFER', 'ACK', 'NAK'].includes(dh.op);
        if (server && !port.dhcpTrust) {
          return this.ev('SEC', 'drop', `🛡 DHCP Snooping: ${port.name}(비신뢰 포트)에서 온 DHCP ${dh.op} 차단`, 'DHCP 서버 메시지(Offer/Ack)는 관리자가 trust로 지정한 포트(진짜 DHCP 서버 방향)에서만 허용됩니다. 비신뢰 포트에서 서버 메시지가 왔다는 것은 누군가 가짜(Rogue) DHCP 서버를 돌린다는 뜻입니다.', frame);
        }
        if (!server && !port.dhcpTrust) {
          if (dh.chaddr !== frame.src) return this.ev('SEC', 'drop', `🛡 DHCP Snooping: 이더넷 출발지 MAC ≠ DHCP chaddr → 폐기`, 'DHCP 고갈(Starvation) 공격은 chaddr만 바꿔가며 주소를 요청합니다. 스누핑은 두 값이 다르면 폐기합니다.', frame);
          if (port.dhcpRate) {
            port.dhcpHist = port.dhcpHist.filter((t) => t > this.sim.time - 1000); port.dhcpHist.push(this.sim.time);
            if (port.dhcpHist.length > port.dhcpRate) return this.errDisable(port, `DHCP Snooping 속도 제한 초과: ${port.name}에서 1초에 ${port.dhcpRate}개가 넘는 DHCP 요청이 들어왔습니다 (DHCP 고갈 공격 의심).`);
          }
        }
        if (dh.op === 'ACK' && dh.yiaddr) {
          const e = this.mac.get(vlan + '|' + dh.chaddr);
          this.snoop.bindings = this.snoop.bindings.filter((b) => b.mac !== dh.chaddr);
          this.snoop.bindings.push({ mac: dh.chaddr, ip: dh.yiaddr, vlan, port: e ? e.port.name : '?' });
          notes.push(`DHCP Snooping: 바인딩 기록 (${dh.chaddr} ↔ ${dh.yiaddr}). 이 표는 DAI가 ARP 검증에 사용합니다.`);
        }
      }
      /* Dynamic ARP Inspection */
      if (frame.type === 'ARP' && this.daiVlans.includes(vlan) && !port.arpTrust) {
        const a = frame.payload;
        const b = this.snoop.bindings.concat(this.staticBind).find((x) => x.ip === a.spa && x.vlan === vlan);
        if (!b || b.mac !== a.sha || frame.src !== a.sha) {
          return this.ev('SEC', 'drop', `🛡 DAI: ${port.name}에서 온 위조 의심 ARP 차단 (${a.spa} ↔ ${a.sha})`,
            `Dynamic ARP Inspection은 비신뢰 포트로 들어온 ARP의 "보낸이 IP–MAC" 쌍을 DHCP Snooping 바인딩 표(또는 ip source binding)와 대조합니다. ` +
            (b ? `표에는 ${a.spa}의 MAC이 ${b.mac}로 기록되어 있는데 ARP는 ${a.sha}라고 주장합니다 → ARP 스푸핑으로 판단.` : `표에 ${a.spa}에 대한 기록이 없습니다 → 검증 불가로 폐기. (고정 IP 장비는 ip source binding 으로 등록하거나 포트를 trust로 지정)`), frame);
        }
        notes.push('DAI: ARP의 IP–MAC 쌍이 바인딩 표와 일치 → 통과.');
      }
      /* MAC 학습 */
      const key = vlan + '|' + frame.src, known = this.mac.get(key);
      if (!known) {
        if (this.mac.size >= this.camSize) {
          notes.push(`⚠ MAC 테이블이 가득 차서(${this.camSize}개) 출발지 MAC ${frame.src}을 학습하지 못했습니다.`);
          if (!this.camWarned) { this.camWarned = true; this.ev('SEC', 'info', `⚠ MAC 주소 테이블(CAM) 가득 참 (${this.camSize}/${this.camSize})`, '테이블이 가득 차면 스위치는 새 MAC을 학습할 수 없고, 모르는 목적지는 전부 플러딩합니다. 즉 스위치가 허브처럼 동작해 같은 VLAN의 모든 포트에서 남의 트래픽을 볼 수 있게 됩니다. MAC 플러딩 공격의 목표가 바로 이것입니다. 방어: Port Security.'); }
        } else { this.mac.set(key, { port, type: 'dynamic' }); notes.push(`출발지 MAC ${frame.src} → ${port.name} 학습 (MAC 테이블에 기록).`); }
      } else if (known.port !== port) { known.port = port; notes.push(`출발지 MAC ${frame.src}의 위치가 ${port.name}로 바뀜 → 테이블 갱신.`); }
      /* 포워딩 결정 */
      const dst = frame.dst === NL.BC ? null : this.mac.get(vlan + '|' + frame.dst);
      if (dst) {
        if (dst.port === port) return this.ev('L2', 'drop', `필터링: 목적지 ${frame.dst}가 수신 포트와 같은 쪽 → 전달 안 함`, notes.join(' '), frame);
        notes.push(`목적지 MAC ${frame.dst}는 테이블에 ${dst.port.name}로 기록되어 있음 → 그 포트로만 전달(유니캐스트 포워딩).`);
        this.out(dst.port, frame, vlan);
        return this.ev('L2', 'fwd', `스위칭: ${port.name} → ${dst.port.name}  [${NL.shortLabel(frame)}]`, notes.join('\n'), frame);
      }
      const outs = this.ports.filter((p) => p !== port && this.out(p, frame, vlan)).map((p) => p.name);
      notes.push(frame.dst === NL.BC ? `목적지가 브로드캐스트(ff:ff:ff:ff:ff:ff) → 같은 VLAN ${vlan}의 모든 포트로 플러딩.` : `목적지 MAC ${frame.dst}가 MAC 테이블에 없음(Unknown Unicast) → 같은 VLAN ${vlan}의 모든 포트로 플러딩.`);
      this.ev('L2', 'fwd', `플러딩: ${port.name} → ${outs.join(', ') || '(보낼 포트 없음)'}  [${NL.shortLabel(frame)}]`, notes.join('\n'), frame);
    }
    out(p, frame, vlan) {
      if (p.shutdown || p.errDisabled || !p.link) return false;
      let tag;
      if (p.mode === 'access') { if (p.vlan !== vlan) return false; tag = null; }
      else { if (p.allowed && !p.allowed.includes(vlan)) return false; tag = vlan === 1 ? null : vlan; }
      return this.sim.transmit(p, Object.assign({}, frame, { vlan: tag }));
    }

    /* ----- show ----- */
    showMac() {
      const L = ['          Mac Address Table', '  Vlan    Mac Address          Type       Port', '  ----    -----------------    -------    ------'];
      for (const [k, e] of this.mac) { const [v, m] = k.split('|'); L.push(`  ${NL.pad(v, 8)}${NL.pad(m, 21)}${NL.pad(e.type, 11)}${e.port.name}`); }
      L.push(`  항목 수: ${this.mac.size} / 최대 ${this.camSize}`);
      return L.join('\n');
    }
    showVlan() {
      const L = ['  VLAN  Name              Ports', '  ----  ----------------  -----------------------------'];
      for (const [id, name] of [...this.vlans].sort((a, b) => a[0] - b[0])) L.push(`  ${NL.pad(id, 6)}${NL.pad(name, 18)}${this.ports.filter((p) => p.mode === 'access' && p.vlan === id).map((p) => p.name).join(', ')}`);
      const tr = this.ports.filter((p) => p.mode === 'trunk');
      if (tr.length) L.push('  트렁크 포트: ' + tr.map((p) => `${p.name}(허용: ${p.allowed ? p.allowed.join(',') : '전체'})`).join(', '));
      return L.join('\n');
    }
    showIfStatus() {
      const L = ['  Port     Status         Vlan     Mode'];
      this.ports.forEach((p) => L.push(`  ${NL.pad(p.name, 9)}${NL.pad(p.errDisabled ? 'err-disabled' : p.shutdown ? 'disabled' : p.link ? 'connected' : 'notconnect', 15)}${NL.pad(p.mode === 'trunk' ? 'trunk' : p.vlan, 9)}${p.mode}`));
      return L.join('\n');
    }
    showPs() {
      const L = ['  Port     MaxAddr  CurrentAddr  Violations  Action     Status'];
      this.ports.filter((p) => p.ps.on).forEach((p) => L.push(`  ${NL.pad(p.name, 9)}${NL.pad(p.ps.max, 9)}${NL.pad(p.ps.macs.length, 13)}${NL.pad(p.ps.count, 12)}${NL.pad(p.ps.violation, 11)}${p.errDisabled ? 'err-disabled' : 'secure-up'}`));
      return L.length > 1 ? L.join('\n') : '  Port Security가 설정된 포트가 없습니다.';
    }
    showSnoop() {
      const L = [`  DHCP Snooping: ${this.snoop.on ? '활성' : '비활성'}   대상 VLAN: ${this.snoop.vlans.join(',') || '-'}`,
        `  신뢰(trust) 포트: ${this.ports.filter((p) => p.dhcpTrust).map((p) => p.name).join(', ') || '없음'}`, '  바인딩 표:', '  MAC 주소             IP 주소           VLAN  Port'];
      this.snoop.bindings.forEach((b) => L.push(`  ${NL.pad(b.mac, 21)}${NL.pad(b.ip, 18)}${NL.pad(b.vlan, 6)}${b.port}  (dhcp-snooping)`));
      this.staticBind.forEach((b) => L.push(`  ${NL.pad(b.mac, 21)}${NL.pad(b.ip, 18)}${NL.pad(b.vlan, 6)}${b.port}  (static)`));
      return L.join('\n');
    }
    showDai() { return `  Dynamic ARP Inspection VLAN: ${this.daiVlans.join(',') || '없음'}\n  ARP 신뢰 포트: ${this.ports.filter((p) => p.arpTrust).map((p) => p.name).join(', ') || '없음'}`; }
    panel() { return `${this.name} (L2 스위치)\n\n[MAC 주소 테이블]\n${this.showMac()}\n\n[VLAN]\n${this.showVlan()}\n\n[포트 상태]\n${this.showIfStatus()}` + (this.snoop.on || this.staticBind.length ? `\n\n[DHCP Snooping]\n${this.showSnoop()}` : '') + (this.daiVlans.length ? `\n\n[DAI]\n${this.showDai()}` : ''); }
    runningConfig() {
      const L = ['hostname ' + this.name];
      for (const [id, name] of this.vlans) if (id !== 1) { L.push('vlan ' + id); if (name !== 'VLAN' + id) L.push(' name ' + name); }
      if (this.snoop.on) L.push('ip dhcp snooping');
      this.snoop.vlans.forEach((v) => L.push('ip dhcp snooping vlan ' + v));
      this.daiVlans.forEach((v) => L.push('ip arp inspection vlan ' + v));
      this.staticBind.forEach((b) => L.push(`ip source binding ${b.mac} vlan ${b.vlan} ${b.ip} interface ${b.port}`));
      this.ports.forEach((p) => {
        const c = [];
        if (p.mode === 'trunk') { c.push(' switchport mode trunk'); if (p.allowed) c.push(' switchport trunk allowed vlan ' + p.allowed.join(',')); }
        else if (p.vlan !== 1) c.push(' switchport access vlan ' + p.vlan);
        if (p.ps.on) { c.push(' switchport port-security'); if (p.ps.max !== 1) c.push(' switchport port-security maximum ' + p.ps.max); if (p.ps.violation !== 'shutdown') c.push(' switchport port-security violation ' + p.ps.violation); }
        if (p.dhcpTrust) c.push(' ip dhcp snooping trust');
        if (p.dhcpRate) c.push(' ip dhcp snooping limit rate ' + p.dhcpRate);
        if (p.arpTrust) c.push(' ip arp inspection trust');
        if (p.shutdown) c.push(' shutdown');
        if (c.length) { L.push('interface ' + p.name); c.forEach((x) => L.push(x)); }
      });
      return L;
    }
    cliTables() { return TABLES; }
  }

  const vnum = (v) => { const n = +v; if (!(n >= 1 && n <= 4094)) NL.err('VLAN 번호는 1~4094 입니다.'); return n; };
  const each = (sw, fn) => { if (!sw.cli.ifs.length) NL.err('인터페이스가 선택되지 않았습니다.'); sw.cli.ifs.forEach(fn); };
  const EXEC = [
    { p: 'show mac address-table', d: 'MAC 주소 테이블 (어느 MAC이 어느 포트에 있는지)', f() { this.print(this.showMac()); } },
    { p: 'show vlan', d: 'VLAN 목록과 소속 포트', f() { this.print(this.showVlan()); } },
    { p: 'show vlan brief', f() { this.print(this.showVlan()); } },
    { p: 'show interfaces status', d: '포트 상태', f() { this.print(this.showIfStatus()); } },
    { p: 'show interfaces trunk', d: '트렁크 포트', f() { this.print(this.showVlan()); } },
    { p: 'show port-security', d: 'Port Security 상태', f() { this.print(this.showPs()); } },
    { p: 'show ip dhcp snooping', d: 'DHCP Snooping 상태', f() { this.print(this.showSnoop()); } },
    { p: 'show ip dhcp snooping binding', d: 'DHCP Snooping 바인딩 표', f() { this.print(this.showSnoop()); } },
    { p: 'show ip arp inspection', d: 'DAI 상태', f() { this.print(this.showDai()); } },
    { p: 'show running-config', d: '현재 설정 전체', f() { this.print(this.runningConfig().join('\n')); } },
    { p: 'clear mac address-table', d: 'MAC 테이블 비우기', f() { this.mac.clear(); this.camWarned = false; this.print('MAC 주소 테이블을 비웠습니다.'); } },
    { p: 'clear mac address-table dynamic', f() { this.mac.clear(); this.camWarned = false; this.print('MAC 주소 테이블을 비웠습니다.'); } },
    { p: 'write memory', d: '설정 저장', f() { this.print('[OK] (시뮬레이터는 상단의 저장 버튼으로 토폴로지 전체를 저장합니다)'); } },
  ];
  const CONFIG = [
    { p: 'hostname <name>', d: '장비 이름 변경', f(n) { if (this.sim.dev(n) && this.sim.dev(n) !== this) NL.err('이미 사용 중인 이름입니다.'); this.name = n; } },
    { p: 'vlan <id>', d: 'VLAN 생성 / VLAN 설정 모드', f(id) { const n = vnum(id); if (!this.vlans.has(n)) this.vlans.set(n, 'VLAN' + n); this.cli.vlan = n; this.cli.mode = 'config-vlan'; } },
    { p: 'no vlan <id>', d: 'VLAN 삭제', f(id) { const n = vnum(id); if (n === 1) NL.err('VLAN 1은 삭제할 수 없습니다.'); this.vlans.delete(n); } },
    { p: 'interface range *', d: '여러 포트 한꺼번에 선택 (예: interface range fa0/1-4)', f(rest) {
      const m = /^([a-z]+)(\d+)\/(\d+)-(\d+)$/i.exec(rest.join('').replace(/\s/g, ''));
      if (!m) NL.err('사용법: interface range fa0/1-4');
      const ps = []; for (let i = +m[3]; i <= +m[4]; i++) { const p = this.port(`fa${m[2]}/${i}`); if (p) ps.push(p); }
      if (!ps.length) NL.err('해당 범위에 포트가 없습니다.');
      this.cli.ifs = ps; this.cli.mode = 'config-if';
    } },
    { p: 'interface *', d: '포트 설정 모드 (예: interface fa0/1)', f(rest) { const p = this.port(rest.join('')); if (!p) NL.err('그런 인터페이스가 없습니다. 이 스위치의 포트: Fa0/1 ~ Fa0/8'); this.cli.ifs = [p]; this.cli.mode = 'config-if'; } },
    { p: 'ip dhcp snooping', d: 'DHCP Snooping 전역 활성화', f() { this.snoop.on = true; } },
    { p: 'no ip dhcp snooping', f() { this.snoop.on = false; } },
    { p: 'ip dhcp snooping vlan <id>', d: 'DHCP Snooping 적용 VLAN', f(id) { const n = vnum(id); if (!this.snoop.vlans.includes(n)) this.snoop.vlans.push(n); } },
    { p: 'no ip dhcp snooping vlan <id>', f(id) { this.snoop.vlans = this.snoop.vlans.filter((v) => v !== +id); } },
    { p: 'ip arp inspection vlan <id>', d: 'DAI(동적 ARP 검사) 적용 VLAN', f(id) { const n = vnum(id); if (!this.daiVlans.includes(n)) this.daiVlans.push(n); } },
    { p: 'no ip arp inspection vlan <id>', f(id) { this.daiVlans = this.daiVlans.filter((v) => v !== +id); } },
    { p: 'ip source binding <mac> vlan <id> <ip> interface <if>', d: '고정 IP 장비의 IP–MAC 수동 등록 (DAI용)', f(mac, id, ip, ifn) {
      if (!NL.isIp(ip)) NL.err('IP 주소가 올바르지 않습니다.'); const p = this.port(ifn); if (!p) NL.err('인터페이스가 없습니다.');
      this.staticBind = this.staticBind.filter((b) => b.ip !== ip); this.staticBind.push({ mac: mac.toLowerCase(), ip, vlan: vnum(id), port: p.name });
    } },
    { p: 'no ip source binding <mac> vlan <id> <ip> interface <if>', f(mac, id, ip) { this.staticBind = this.staticBind.filter((b) => b.ip !== ip); } },
  ];
  const IF = [
    { p: 'switchport mode <mode>', d: 'access(단일 VLAN) 또는 trunk(여러 VLAN, 802.1Q 태그)', f(m) { m = m.toLowerCase(); if (!['access', 'trunk'].includes(m)) NL.err('access 또는 trunk'); each(this, (p) => { p.mode = m; }); } },
    { p: 'switchport access vlan <id>', d: '액세스 포트의 소속 VLAN', f(id) { const n = vnum(id); if (!this.vlans.has(n)) { this.vlans.set(n, 'VLAN' + n); this.print(`% VLAN ${n}이 없어서 새로 만들었습니다.`); } each(this, (p) => { p.vlan = n; }); } },
    { p: 'switchport trunk allowed vlan <list>', d: '트렁크 허용 VLAN (예: 10,20 또는 all)', f(list) { const a = list.toLowerCase() === 'all' ? null : list.split(',').map(vnum); each(this, (p) => { p.allowed = a; }); } },
    { p: 'switchport port-security', d: 'Port Security 켜기 (MAC 개수 제한)', f() { each(this, (p) => { if (p.mode !== 'access') NL.err('Port Security는 액세스 포트에만 설정할 수 있습니다.'); p.ps.on = true; p.ps.macs = []; }); } },
    { p: 'no switchport port-security', f() { each(this, (p) => { p.ps.on = false; p.ps.macs = []; }); } },
    { p: 'switchport port-security maximum <n>', d: '허용 MAC 개수', f(n) { if (!(+n >= 1)) NL.err('1 이상의 숫자'); each(this, (p) => { p.ps.max = +n; }); } },
    { p: 'switchport port-security violation <mode>', d: '위반 시 동작: shutdown | restrict | protect', f(m) { m = m.toLowerCase(); if (!['shutdown', 'restrict', 'protect'].includes(m)) NL.err('shutdown | restrict | protect'); each(this, (p) => { p.ps.violation = m; }); } },
    { p: 'ip dhcp snooping trust', d: '진짜 DHCP 서버 방향 포트로 지정', f() { each(this, (p) => { p.dhcpTrust = true; }); } },
    { p: 'no ip dhcp snooping trust', f() { each(this, (p) => { p.dhcpTrust = false; }); } },
    { p: 'ip dhcp snooping limit rate <n>', d: '초당 DHCP 요청 수 제한', f(n) { each(this, (p) => { p.dhcpRate = +n || 0; }); } },
    { p: 'ip arp inspection trust', d: 'ARP 검사를 생략할 신뢰 포트', f() { each(this, (p) => { p.arpTrust = true; }); } },
    { p: 'no ip arp inspection trust', f() { each(this, (p) => { p.arpTrust = false; }); } },
    { p: 'shutdown', d: '포트 끄기', f() { each(this, (p) => { p.shutdown = true; }); } },
    { p: 'no shutdown', d: '포트 켜기 (err-disabled 복구 포함)', f() { each(this, (p) => { p.shutdown = false; p.errDisabled = false; p.ps.macs = []; p.dhcpHist = []; }); } },
    { p: 'description *', f() {} },
  ];
  const VLAN = [{ p: 'name <name>', d: 'VLAN 이름', f(n) { this.vlans.set(this.cli.vlan, n); } }];
  const TABLES = { exec: EXEC, config: CONFIG, sub: { 'config-if': IF, 'config-vlan': VLAN } };

  NL.Switch = Switch;
  NL.register('switch', Switch, 'SW', '스위치');
})(typeof window !== 'undefined' ? window : globalThis);
