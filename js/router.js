/* NetLab 라우터/방화벽 — 정적 라우팅, 서브인터페이스, ACL, NAT/PAT, DHCP 서버, 상태 기반 방화벽 */
(function (g) {
  'use strict';
  const NL = g.NL;

  /* ACL/방화벽 규칙 파서:  permit|deny [proto] src [dst [eq port]] [established] */
  function parseRule(tk, extended) {
    const action = (tk[0] || '').toLowerCase();
    if (!['permit', 'deny'].includes(action)) NL.err('permit 또는 deny 로 시작해야 합니다.');
    let i = 1;
    const e = { action, proto: 'ip', src: null, dst: { any: true }, port: null, est: false, hits: 0, text: tk.join(' ') };
    const spec = () => {
      const t = (tk[i] || '').toLowerCase();
      if (t === 'any') { i++; return { any: true }; }
      if (t === 'host') { if (!NL.isIp(tk[i + 1] || '')) NL.err('host 뒤에 IP 주소가 필요합니다.'); i += 2; return { ip: tk[i - 1], wc: '0.0.0.0' }; }
      const m = /^(\d+\.\d+\.\d+\.\d+)\/(\d+)$/.exec(t);
      if (m && NL.isIp(m[1]) && +m[2] <= 32) { i++; return { ip: m[1], wc: NL.int2ip((~NL.ip2int(NL.lenMask(+m[2]))) >>> 0) }; }
      if (NL.isIp(t)) { if (NL.isIp(tk[i + 1] || '')) { i += 2; return { ip: t, wc: tk[i - 1] }; } i++; return { ip: t, wc: '0.0.0.0' }; }
      NL.err('주소 형식: any | host A.B.C.D | A.B.C.D 와일드카드 | A.B.C.D/길이');
    };
    if (extended) {
      e.proto = (tk[i++] || '').toLowerCase();
      if (!['ip', 'icmp', 'tcp', 'udp'].includes(e.proto)) NL.err('프로토콜: ip | icmp | tcp | udp');
      e.src = spec(); e.dst = spec();
      if ((tk[i] || '').toLowerCase() === 'eq') { e.port = +tk[i + 1]; if (!e.port) NL.err('eq 뒤에 포트 번호가 필요합니다.'); i += 2; }
      if ((tk[i] || '').toLowerCase() === 'established') { e.est = true; i++; }
    } else e.src = spec();
    if (i < tk.length) NL.err('해석할 수 없는 부분: ' + tk.slice(i).join(' '));
    return e;
  }
  const addrMatch = (s, ip) => s.any || ((NL.ip2int(ip) & ~NL.ip2int(s.wc)) >>> 0) === ((NL.ip2int(s.ip) & ~NL.ip2int(s.wc)) >>> 0);
  function ruleMatch(e, pkt) {
    if (e.proto !== 'ip' && e.proto !== pkt.proto.toLowerCase()) return false;
    if (!addrMatch(e.src, pkt.src) || !addrMatch(e.dst, pkt.dst)) return false;
    if (e.port != null && pkt.payload.dport !== e.port) return false;
    if (e.est && !(pkt.proto === 'TCP' && (pkt.payload.flags.ack || pkt.payload.flags.rst))) return false;
    return true;
  }
  const pktDesc = (pkt) => `${pkt.proto} ${pkt.src}${pkt.payload.sport ? ':' + pkt.payload.sport : ''} → ${pkt.dst}${pkt.payload.dport ? ':' + pkt.payload.dport : ''}`;

  class Router extends NL.L3Device {
    constructor(sim, type, name, x, y) {
      super(sim, type, name, x, y);
      this.forwarding = true; this.defTtl = 255;
      ['Gi0/0', 'Gi0/1', 'Gi0/2'].forEach((n) => this.addIface(n, true));
      this.acls = new Map(); this.nat = { statics: [], overload: null, table: [] };
      this.pools = []; this.excluded = [];
      this.cli = { mode: 'user', ifc: null, pool: null };
      this.udp.set(67, (pkt, iface) => this.dhcpServe(pkt, iface));
    }
    prompt() { return NL.iosPrompt(this) + ' '; }
    exec(line) { NL.iosExec(this, line); }
    cliTables() { return TABLES; }
    ownsIp(ip, iface) { return iface.ip === ip || (iface.nat === 'outside' && this.nat.statics.some((s) => s.global === ip)); }

    /* ----- ACL ----- */
    aclCheck(id, pkt) {
      const list = this.acls.get(id);
      if (!list) return { permit: true };
      for (const e of list) if (ruleMatch(e, pkt)) { e.hits++; return { permit: e.action === 'permit', e }; }
      return { permit: false, e: null };
    }
    aclDeny(id, dir, iface, r, pkt, errIf) {
      this.ev('ACL', 'drop', `🚫 ACL ${id} (${iface.name} ${dir}) 차단: ${pktDesc(pkt)}`,
        (r.e ? `일치한 규칙: "${r.e.text}".` : `어떤 규칙과도 일치하지 않아 ACL 끝의 "암묵적 deny any"에 걸렸습니다. (ACL은 위에서부터 순서대로 검사하고, 마지막에는 보이지 않는 deny any가 있습니다)`) +
        ' 라우터의 ACL은 패킷 하나하나를 독립적으로 검사하는 Stateless 필터입니다. 출발지에 ICMP "관리상 차단"을 알립니다.', this.pf(pkt, iface));
      this.icmpError(3, 13, pkt, errIf);
    }
    preRoute(iface, pkt) {
      if (iface.aclIn != null) { const r = this.aclCheck(iface.aclIn, pkt); if (!r.permit) { this.aclDeny(iface.aclIn, 'in', iface, r, pkt, iface); return false; } }
      if (iface.nat === 'outside') this.natIn(pkt);
      return true;
    }
    postRoute(inIf, outIf, pkt) {
      if (this.fwFilter && !this.fwFilter(inIf, outIf, pkt)) return null;
      const before = NL.clone(pkt);
      if (inIf && inIf.nat === 'inside' && outIf.nat === 'outside') this.natOut(pkt, outIf);
      if (outIf.aclOut != null) { const r = this.aclCheck(outIf.aclOut, pkt); if (!r.permit) { this.aclDeny(outIf.aclOut, 'out', outIf, r, before, inIf); return null; } }
      return pkt;
    }

    /* ----- NAT ----- */
    natOut(pkt, outIf) {
      const st = this.nat.statics.find((s) => s.local === pkt.src);
      if (st) { this.ev('NAT', 'info', `정적 NAT: 출발지 ${pkt.src} → ${st.global}`, '1:1로 고정된 주소 변환입니다. 내부 서버를 외부에 공개할 때 주로 사용합니다.'); pkt.src = st.global; return; }
      const ov = this.nat.overload;
      if (!ov || ov.ifname !== outIf.name || !this.acls.get(ov.acl) || !this.aclCheck(ov.acl, pkt).permit) return;
      const p = pkt.payload;
      const icmp = pkt.proto === 'ICMP';
      if (icmp && p.type !== 8) return;
      const lport = icmp ? p.id : p.sport;
      let e = this.nat.table.find((x) => x.proto === pkt.proto && x.local === pkt.src && x.lport === lport);
      if (!e) {
        let gp = lport;
        while (this.nat.table.some((x) => x.proto === pkt.proto && x.gport === gp)) gp = gp >= 65535 ? 1024 : gp + 1;
        e = { proto: pkt.proto, local: pkt.src, lport, global: outIf.ip, gport: gp, dst: pkt.dst };
        this.nat.table.push(e);
      }
      this.ev('NAT', 'info', `NAT(PAT) 변환: ${pkt.src}:${lport} → ${e.global}:${e.gport}`,
        `사설 IP(${pkt.src})는 인터넷에서 라우팅되지 않으므로, 출발지 IP를 라우터의 공인 IP(${e.global})로 바꿉니다. 여러 내부 호스트가 공인 IP 하나를 공유하므로 포트 번호(ICMP는 Identifier)로 누구의 통신인지 구분합니다 → NAT 테이블에 기록해 두고, 응답이 돌아오면 역변환합니다. (show ip nat translations)`);
      pkt.src = e.global; if (icmp) p.id = e.gport; else p.sport = e.gport;
    }
    natIn(pkt) {
      const st = this.nat.statics.find((s) => s.global === pkt.dst);
      if (st) { this.ev('NAT', 'info', `정적 NAT: 목적지 ${pkt.dst} → ${st.local}`, '외부에서 공인 주소로 들어온 패킷을 내부 사설 주소로 바꿔 전달합니다.'); pkt.dst = st.local; return; }
      const p = pkt.payload;
      let proto = pkt.proto, gp, err = false;
      if (proto === 'ICMP') {
        if (p.type === 0) gp = p.id;
        else if (p.orig) { err = true; proto = p.orig.proto; gp = proto === 'ICMP' ? p.orig.id : p.orig.sport; }
        else return;
      } else gp = p.dport;
      const e = this.nat.table.find((x) => x.proto === proto && x.gport === gp && x.global === pkt.dst);
      if (!e) return;
      this.ev('NAT', 'info', `NAT 역변환: ${pkt.dst}:${gp} → ${e.local}:${e.lport}`, 'NAT 테이블에서 일치하는 항목을 찾아 목적지를 원래의 사설 IP/포트로 되돌립니다. 테이블에 없는 외부발 패킷은 내부로 들어올 수 없으므로, NAT는 부수적으로 내부망을 숨기는 효과도 있습니다.');
      pkt.dst = e.local;
      if (err) { p.orig.src = e.local; if (proto === 'ICMP') p.orig.id = e.lport; else p.orig.sport = e.lport; }
      else if (proto === 'ICMP') p.id = e.lport; else p.dport = e.lport;
    }

    /* ----- DHCP 서버 ----- */
    dhcpServe(pkt, iface) {
      const d = pkt.payload.data;
      if (!d || d.app !== 'DHCP' || !iface.ip) return;
      const pool = this.pools.find((p) => p.net && NL.inNet(iface.ip, p.net, p.mask));
      if (!pool) return;
      const reply = (op, ip, title, why) => {
        const data = { app: 'DHCP', op, xid: d.xid, chaddr: d.chaddr, yiaddr: ip, mask: pool.mask, gw: pool.gw, dns: pool.dns, server: iface.ip };
        const f = this.mk(iface, d.chaddr, 'IPv4', { src: iface.ip, dst: '255.255.255.255', ttl: 255, proto: 'UDP', payload: { sport: 67, dport: 68, data } });
        this.ev('DHCP', 'tx', title, why, f);
        this.sim.transmit(iface.port, f);
      };
      if (d.op === 'DISCOVER') {
        let ip = pool.leases[d.chaddr];
        if (!ip) {
          const used = Object.values(pool.leases), bc = NL.ip2int(NL.bcast(pool.net, pool.mask));
          for (let n = NL.ip2int(pool.net) + 1; n < bc; n++) {
            const c = NL.int2ip(n);
            if (used.includes(c) || this.isMyIp(c) || c === pool.gw || this.excluded.some((x) => n >= NL.ip2int(x[0]) && n <= NL.ip2int(x[1]))) continue;
            ip = c; break;
          }
        }
        if (!ip) return this.ev('DHCP', 'drop', `⚠ DHCP 풀 "${pool.name}" 고갈 — 줄 수 있는 주소가 없음`, '풀의 모든 주소가 임대(예약)되었습니다. 정상 사용자는 IP를 받지 못합니다. 가짜 MAC으로 주소를 모두 받아가는 DHCP 고갈(Starvation) 공격이 이런 상태를 만듭니다. (show ip dhcp binding / clear ip dhcp binding *)');
        pool.leases[d.chaddr] = ip;
        reply('OFFER', ip, `DHCP Offer → ${d.chaddr}: "${ip}를 쓰세요"`, `풀 "${pool.name}"에서 비어 있는 주소 ${ip}를 골라 제안하고, 다른 클라이언트에게 중복 제안하지 않도록 예약해 둡니다.`);
      } else if (d.op === 'REQUEST') {
        if (d.server !== iface.ip) { if (pool.leases[d.chaddr]) { delete pool.leases[d.chaddr]; this.ev('DHCP', 'info', `클라이언트 ${d.chaddr}가 다른 DHCP 서버(${d.server})를 선택 → 예약 회수`, '브로드캐스트된 Request를 보고, 내 Offer가 선택받지 못했음을 알았습니다.'); } return; }
        const ip = pool.leases[d.chaddr];
        if (ip && ip === d.requested) reply('ACK', ip, `DHCP Ack → ${d.chaddr}: ${ip} 임대 확정`, '임대를 확정합니다. 마스크·게이트웨이·DNS 정보도 함께 전달됩니다.');
      }
    }

    /* ----- show ----- */
    ifStatus(i) { const p = i.port; return p.shutdown ? ['administratively down', 'down'] : p.link ? ['up', 'up'] : ['down', 'down']; }
    showIf() {
      const L = ['  Interface     IP-Address        Status                  Protocol'];
      this.ifaces.forEach((i) => { const s = this.ifStatus(i); L.push(`  ${NL.pad(i.name, 14)}${NL.pad(i.ip || 'unassigned', 18)}${NL.pad(s[0], 24)}${s[1]}`); });
      return L.join('\n');
    }
    showRoute() {
      const L = ['  Codes: C - 직접 연결(connected), S - 정적(static), * - 기본 경로'];
      const def = this.routes.find((r) => r.mask === '0.0.0.0');
      L.push(def ? `  Gateway of last resort is ${def.gw} to network 0.0.0.0` : '  Gateway of last resort is not set');
      this.ifaces.filter((i) => this.ifUp(i)).forEach((i) => L.push(`  C     ${NL.net(i.ip, i.mask)}/${NL.maskLen(i.mask)} is directly connected, ${i.name}`));
      this.routes.forEach((r) => L.push(`  S${r.mask === '0.0.0.0' ? '*' : ' '}    ${r.net}/${NL.maskLen(r.mask)} [1/0] via ${r.gw}${this.connectedFor(r.gw) ? '' : '   (다음 홉에 도달 불가 — 비활성)'}`));
      return L.join('\n');
    }
    showAcl() {
      if (!this.acls.size) return '  설정된 ACL이 없습니다.';
      const L = [];
      this.acls.forEach((list, id) => { L.push(`  ${id < 100 ? 'Standard' : 'Extended'} IP access list ${id}`); list.forEach((e, n) => L.push(`    ${(n + 1) * 10} ${e.text}${e.hits ? `  (${e.hits} matches)` : ''}`)); L.push('    (암묵적 deny any)'); });
      this.ifaces.forEach((i) => { if (i.aclIn != null) L.push(`  적용: ${i.name} in ← ACL ${i.aclIn}`); if (i.aclOut != null) L.push(`  적용: ${i.name} out ← ACL ${i.aclOut}`); });
      return L.join('\n');
    }
    showNat() {
      const L = ['  Pro   Inside global          Inside local           Outside global'];
      this.nat.statics.forEach((s) => L.push(`  ---   ${NL.pad(s.global, 23)}${NL.pad(s.local, 23)}---  (static)`));
      this.nat.table.forEach((e) => L.push(`  ${NL.pad(e.proto.toLowerCase(), 6)}${NL.pad(e.global + ':' + e.gport, 23)}${NL.pad(e.local + ':' + e.lport, 23)}${e.dst}`));
      return L.length > 1 ? L.join('\n') : '  NAT 변환 항목이 없습니다.';
    }
    showDhcp() {
      const L = ['  IP address        Client MAC           Pool'];
      this.pools.forEach((p) => Object.entries(p.leases).forEach(([mac, ip]) => L.push(`  ${NL.pad(ip, 18)}${NL.pad(mac, 21)}${p.name}`)));
      this.pools.forEach((p) => { if (p.net) { const total = NL.ip2int(NL.bcast(p.net, p.mask)) - NL.ip2int(p.net) - 1; L.push(`  풀 "${p.name}" (${p.net}/${NL.maskLen(p.mask)}): 임대 ${Object.keys(p.leases).length}건 / 호스트 주소 ${total}개`); } });
      return L.join('\n');
    }
    panel() {
      return `${this.name} (${NL.types[this.type].label})\n\n[인터페이스]\n${this.showIf()}\n\n[라우팅 테이블]\n${this.showRoute()}\n\n[ARP 테이블]\n${this.arpText()}` +
        (this.fw ? `\n\n[방화벽]\n${this.showFw()}` : '') + (this.acls.size ? `\n\n[ACL]\n${this.showAcl()}` : '') +
        (this.nat.table.length || this.nat.statics.length ? `\n\n[NAT 테이블]\n${this.showNat()}` : '') + (this.pools.length ? `\n\n[DHCP 임대]\n${this.showDhcp()}` : '');
    }
    runningConfig() {
      const L = ['hostname ' + this.name];
      this.ifaces.forEach((i) => {
        L.push('interface ' + i.name);
        if (i.sub && i.vlan > 0) L.push(' encapsulation dot1Q ' + i.vlan);
        if (i.ip) L.push(` ip address ${i.ip} ${i.mask}`);
        if (i.nat) L.push(' ip nat ' + i.nat);
        if (i.aclIn != null) L.push(` ip access-group ${i.aclIn} in`);
        if (i.aclOut != null) L.push(` ip access-group ${i.aclOut} out`);
        if (!i.sub) L.push(i.port.shutdown ? ' shutdown' : ' no shutdown');
      });
      this.routes.forEach((r) => L.push(`ip route ${r.net} ${r.mask} ${r.gw}`));
      this.acls.forEach((list, id) => list.forEach((e) => L.push(`access-list ${id} ${e.text}`)));
      if (this.nat.overload) L.push(`ip nat inside source list ${this.nat.overload.acl} interface ${this.nat.overload.ifname} overload`);
      this.nat.statics.forEach((s) => L.push(`ip nat inside source static ${s.local} ${s.global}`));
      this.excluded.forEach((x) => L.push(`ip dhcp excluded-address ${x[0]} ${x[1]}`));
      this.pools.forEach((p) => { L.push('ip dhcp pool ' + p.name); if (p.net) L.push(` network ${p.net} ${p.mask}`); if (p.gw) L.push(' default-router ' + p.gw); if (p.dns) L.push(' dns-server ' + p.dns); });
      if (this.fw) {
        if (!this.fw.on) L.push('no firewall enable');
        L.push('firewall default ' + this.fw.policy);
        this.fw.rules.forEach((e) => L.push('firewall rule ' + e.text));
        if (this.fw.synLimit) L.push('firewall syn-limit ' + this.fw.synLimit);
        if (this.fw.icmpLimit) L.push('firewall icmp-limit ' + this.fw.icmpLimit);
      }
      return L;
    }
  }

  /* =================== 상태 기반(Stateful) 방화벽 =================== */
  class Firewall extends Router {
    constructor(sim, type, name, x, y) {
      super(sim, type, name, x, y);
      this.fw = { on: true, policy: 'deny', rules: [], states: new Map(), synLimit: 0, icmpLimit: 0, hist: new Map(), dropped: 0 };
    }
    fwKey(pkt, rev) {
      const p = pkt.payload, icmp = pkt.proto === 'ICMP';
      const sp = icmp ? p.id : p.sport, dp = icmp ? p.id : p.dport;
      return rev ? `${pkt.proto}|${pkt.dst}|${dp}|${pkt.src}|${sp}` : `${pkt.proto}|${pkt.src}|${sp}|${pkt.dst}|${dp}`;
    }
    fwRate(key, limit) {
      const h = (this.fw.hist.get(key) || []).filter((t) => t > this.sim.time - 1000);
      if (h.length >= limit) { this.fw.hist.set(key, h); return false; }
      h.push(this.sim.time); this.fw.hist.set(key, h); return true;
    }
    fwFilter(inIf, outIf, pkt) {
      const f = this.fw;
      if (!f.on || !inIf) return true;
      const p = pkt.payload, d = pktDesc(pkt);
      const drop = (title, why) => { f.dropped++; this.ev('FW', 'drop', '🧱 ' + title, why, this.pf(pkt, inIf)); return false; };
      if (pkt.proto === 'ICMP' && (p.type === 3 || p.type === 11)) return true;
      const isSyn = pkt.proto === 'TCP' && p.flags.syn && !p.flags.ack;
      // 속도 제한은 "규칙상 허용된" 새 연결에만 적용 (차단될 패킷은 어차피 버려짐)
      const limited = () => {
        if (isSyn && f.synLimit && !this.fwRate('syn|' + pkt.dst, f.synLimit))
          return !drop(`SYN 속도 제한 초과 → 폐기: ${d}`, `${pkt.dst}로 향하는 새 TCP 연결 요청(SYN)이 1초에 ${f.synLimit}개를 넘었습니다. SYN Flood로 판단해 초과분을 버려 서버의 백로그 큐를 보호합니다. (정상 사용자의 요청도 일부 버려질 수 있다는 것이 속도 제한의 한계 → 서버의 SYN 쿠키와 함께 사용)`);
        if (pkt.proto === 'ICMP' && p.type === 8 && f.icmpLimit && !this.fwRate('icmp|' + pkt.src, f.icmpLimit))
          return !drop(`ICMP 속도 제한 초과 → 폐기: ${d}`, `${pkt.src}가 1초에 ${f.icmpLimit}개가 넘는 Echo Request를 보냈습니다 (Ping Flood 의심).`);
        return false;
      };
      if (pkt.proto === 'ICMP' && p.type === 8 && f.states.has(this.fwKey(pkt)) && limited()) return false;
      if (f.states.has(this.fwKey(pkt)) || f.states.has(this.fwKey(pkt, true))) {
        this.ev('FW', 'info', `🧱 상태 테이블 일치 → 통과: ${d}`, '이미 허용된 연결(세션)에 속한 패킷입니다. 상태 기반 방화벽은 나가는 연결을 기억해 두었다가 그 응답 패킷은 규칙 검사 없이 자동으로 통과시킵니다. 그래서 "내부→외부 허용" 규칙 하나만 있어도 왕복 통신이 됩니다. (Stateless ACL이라면 돌아오는 방향 규칙도 따로 필요)');
        return true;
      }
      if (pkt.proto === 'TCP' && !isSyn) return drop(`세션 없는 TCP 세그먼트 폐기: ${d} [${NL.flags(p.flags).join(',')}]`, '상태 테이블에 없는 연결의 중간 패킷입니다. 정상적인 TCP는 반드시 SYN으로 시작하므로, SYN 없이 들어온 ACK/FIN/RST 등은 스캔이나 위조 패킷으로 보고 차단합니다.');
      for (let n = 0; n < f.rules.length; n++) {
        const e = f.rules[n];
        if (!ruleMatch(e, pkt)) continue;
        e.hits++;
        if (e.action === 'deny') return drop(`규칙 #${n + 1} (deny) 차단: ${d}`, `일치한 규칙: "${e.text}". 방화벽은 차단할 때 보통 아무 응답도 하지 않습니다(silent drop). 그래서 보낸 쪽은 "시간 초과"만 보게 되고, 포트 스캔 결과는 "filtered"로 나옵니다.`);
        if (limited()) return false;
        f.states.set(this.fwKey(pkt), { t: this.sim.time, d });
        this.ev('FW', 'info', `🧱 규칙 #${n + 1} (permit) 허용 → 새 세션 기록: ${d}`, `일치한 규칙: "${e.text}". 이 연결을 상태 테이블에 기록합니다. 이후 같은 세션의 패킷(응답 포함)은 자동 통과됩니다.`);
        return true;
      }
      if (f.policy === 'permit') { if (limited()) return false; f.states.set(this.fwKey(pkt), { t: this.sim.time, d }); return true; }
      return drop(`기본 정책(deny)으로 차단: ${d}`, '일치하는 규칙이 없습니다. 방화벽의 기본 원칙은 "명시적으로 허용한 것만 통과(default deny)"입니다. 필요한 통신만 firewall rule permit ... 으로 열어주세요.');
    }
    showFw() {
      const f = this.fw, L = [`  상태: ${f.on ? '동작 중' : '꺼짐'}   기본 정책: ${f.policy}   SYN 제한: ${f.synLimit || '없음'}/초   ICMP 제한: ${f.icmpLimit || '없음'}/초   차단 누계: ${f.dropped}`, '  규칙 (위에서부터 순서대로 검사):'];
      if (!f.rules.length) L.push('    (규칙 없음)');
      f.rules.forEach((e, n) => L.push(`    #${n + 1}  ${e.text}${e.hits ? `   (${e.hits} hits)` : ''}`));
      L.push(`  상태(세션) 테이블: ${f.states.size}개`);
      [...f.states.values()].slice(-8).forEach((s) => L.push('    ' + s.d));
      return L.join('\n');
    }
  }

  /* =================== CLI =================== */
  const ipOk = (s) => { if (!NL.isIp(s || '')) NL.err(`"${s}" 는 올바른 IP 주소가 아닙니다.`); return s; };
  const maskOk = (s) => { if (!NL.isMask(s || '')) NL.err(`"${s}" 는 올바른 서브넷 마스크가 아닙니다. 예) 255.255.255.0`); return s; };
  const cur = (r) => r.cli.ifc || NL.err('인터페이스가 선택되지 않았습니다.');
  const isFw = (d) => !!d.fw;
  const EXEC = [
    { p: 'show ip interface brief', d: '인터페이스 IP/상태 요약', f() { this.print(this.showIf()); } },
    { p: 'show ip route', d: '라우팅 테이블', f() { this.print(this.showRoute()); } },
    { p: 'show arp', d: 'ARP 테이블', f() { this.print(this.arpText()); } },
    { p: 'show ip arp', f() { this.print(this.arpText()); } },
    { p: 'show access-lists', d: 'ACL 규칙과 일치 횟수', f() { this.print(this.showAcl()); } },
    { p: 'show ip nat translations', d: 'NAT 변환 테이블', f() { this.print(this.showNat()); } },
    { p: 'show ip dhcp binding', d: 'DHCP 임대 현황', f() { this.print(this.showDhcp()); } },
    { p: 'show firewall', d: '방화벽 규칙/세션', only: isFw, f() { this.print(this.showFw()); } },
    { p: 'show running-config', d: '현재 설정 전체', f() { this.print(this.runningConfig().join('\n')); } },
    { p: 'ping <ip>', d: 'ICMP 연결 확인', f(ip) { this.ping(ipOk(ip), { count: 4 }); } },
    { p: 'traceroute <ip>', d: '경로 추적', f(ip) { this.trace(ipOk(ip)); } },
    { p: 'clear arp', d: 'ARP 테이블 비우기', f() { this.arp.clear(); } },
    { p: 'clear ip nat translation <x>', d: 'NAT 테이블 비우기 (x 자리에 *)', f() { this.nat.table = []; } },
    { p: 'clear ip dhcp binding <x>', d: 'DHCP 임대 초기화 (x 자리에 *)', f() { this.pools.forEach((p) => { p.leases = {}; }); this.print('DHCP 임대 정보를 모두 지웠습니다.'); } },
    { p: 'clear firewall', d: '방화벽 세션 테이블 비우기', only: isFw, f() { this.fw.states.clear(); this.fw.hist.clear(); } },
    { p: 'write memory', d: '설정 저장', f() { this.print('[OK] (시뮬레이터는 상단의 저장 버튼으로 토폴로지 전체를 저장합니다)'); } },
  ];
  const CONFIG = [
    { p: 'hostname <name>', d: '장비 이름 변경', f(n) { if (this.sim.dev(n) && this.sim.dev(n) !== this) NL.err('이미 사용 중인 이름입니다.'); this.name = n; } },
    { p: 'interface *', d: '인터페이스 설정 (예: interface g0/0, 서브인터페이스 g0/0.10)', f(rest) {
      const n = NL.ifName(rest.join(''));
      if (!n) NL.err('인터페이스 이름 형식: g0/0, g0/1, g0/0.10 ...');
      let i = this.iface(n);
      if (!i) {
        const [phy, sub] = n.split('.'), parent = this.iface(phy);
        if (!parent || !sub || parent.sub) NL.err('그런 인터페이스가 없습니다. 이 장비의 포트: ' + this.ports.map((p) => p.name).join(', '));
        i = { name: n, port: parent.port, mac: parent.mac, ip: null, mask: null, vlan: -1, sub: true, nat: null, aclIn: null, aclOut: null };
        this.ifaces.push(i);
      }
      this.cli.ifc = i; this.cli.mode = i.sub ? 'config-subif' : 'config-if';
    } },
    { p: 'no interface *', d: '서브인터페이스 삭제', f(rest) { const i = this.iface(rest.join('')); if (!i || !i.sub) NL.err('서브인터페이스만 삭제할 수 있습니다.'); this.ifaces = this.ifaces.filter((x) => x !== i); } },
    { p: 'ip route <net> <mask> <gw>', d: '정적 경로 추가 (기본 경로: ip route 0.0.0.0 0.0.0.0 <다음홉>)', f(n, m, gw) {
      ipOk(n); maskOk(m); ipOk(gw);
      const net = NL.net(n, m);
      this.routes = this.routes.filter((r) => !(r.net === net && r.mask === m && r.gw === gw));
      this.routes.push({ net, mask: m, gw });
    } },
    { p: 'no ip route <net> <mask> <gw>', d: '정적 경로 삭제', f(n, m, gw) { this.routes = this.routes.filter((r) => !(r.net === NL.net(n, m) && r.mask === m && r.gw === gw)); } },
    { p: 'access-list <n> *', d: 'ACL 규칙 추가  1~99: 표준(출발지만) / 100~199: 확장(프로토콜·출발지·목적지·포트)', f(n, rest) {
      const id = +n; if (!(id >= 1 && id <= 199)) NL.err('ACL 번호: 1~99(표준), 100~199(확장)');
      const e = parseRule(rest, id >= 100);
      if (!this.acls.has(id)) this.acls.set(id, []);
      this.acls.get(id).push(e);
    } },
    { p: 'no access-list <n>', d: 'ACL 삭제', f(n) { this.acls.delete(+n); } },
    { p: 'ip nat inside source list <n> interface <if> overload', d: 'PAT: ACL n에 해당하는 내부 주소를 해당 인터페이스 IP로 변환', f(n, ifn) { const i = this.iface(ifn); if (!i) NL.err('인터페이스가 없습니다.'); this.nat.overload = { acl: +n, ifname: i.name }; } },
    { p: 'ip nat inside source static <local> <global>', d: '정적 NAT (1:1)', f(l, gl) { ipOk(l); ipOk(gl); this.nat.statics = this.nat.statics.filter((s) => s.local !== l); this.nat.statics.push({ local: l, global: gl }); } },
    { p: 'no ip nat inside source *', d: 'NAT 규칙 삭제', f() { this.nat.overload = null; this.nat.statics = []; this.nat.table = []; } },
    { p: 'ip dhcp pool <name>', d: 'DHCP 풀 생성/설정', f(name) { let p = this.pools.find((x) => x.name === name); if (!p) { p = { name, net: null, mask: null, gw: null, dns: null, leases: {} }; this.pools.push(p); } this.cli.pool = p; this.cli.mode = 'dhcp-config'; } },
    { p: 'no ip dhcp pool <name>', f(name) { this.pools = this.pools.filter((x) => x.name !== name); } },
    { p: 'ip dhcp excluded-address <a> *', d: 'DHCP에서 제외할 주소(범위)', f(a, rest) { ipOk(a); const b = rest[0] ? ipOk(rest[0]) : a; this.excluded.push([a, b]); } },
    { p: 'firewall enable', d: '방화벽 켜기', only: isFw, f() { this.fw.on = true; } },
    { p: 'no firewall enable', d: '방화벽 끄기 (일반 라우터처럼 동작)', only: isFw, f() { this.fw.on = false; } },
    { p: 'firewall default <policy>', d: '기본 정책: deny | permit', only: isFw, f(p) { p = p.toLowerCase(); if (!['deny', 'permit'].includes(p)) NL.err('deny 또는 permit'); this.fw.policy = p; } },
    { p: 'firewall rule *', d: '규칙 추가: firewall rule permit tcp any host 10.0.0.5 eq 80', only: isFw, f(rest) { this.fw.rules.push(parseRule(rest, true)); } },
    { p: 'no firewall rule <n>', d: '규칙 삭제 (번호)', only: isFw, f(n) { if (!this.fw.rules[+n - 1]) NL.err('그 번호의 규칙이 없습니다. show firewall 로 확인하세요.'); this.fw.rules.splice(+n - 1, 1); } },
    { p: 'firewall syn-limit <n>', d: '목적지별 초당 SYN 개수 제한 (0=해제)', only: isFw, f(n) { this.fw.synLimit = +n || 0; } },
    { p: 'firewall icmp-limit <n>', d: '출발지별 초당 Ping 개수 제한 (0=해제)', only: isFw, f(n) { this.fw.icmpLimit = +n || 0; } },
  ];
  const IF = [
    { p: 'ip address <ip> <mask>', d: 'IP 주소 설정', f(ip, m) { const i = cur(this); if (i.sub && i.vlan < 0) NL.err('서브인터페이스는 먼저 encapsulation dot1Q <VLAN> 을 설정해야 합니다.'); i.ip = ipOk(ip); i.mask = maskOk(m); } },
    { p: 'no ip address', f() { const i = cur(this); i.ip = null; i.mask = null; } },
    { p: 'no shutdown', d: '인터페이스 켜기 (라우터 포트는 기본이 꺼짐!)', f() { cur(this).port.shutdown = false; } },
    { p: 'shutdown', d: '인터페이스 끄기', f() { cur(this).port.shutdown = true; } },
    { p: 'encapsulation dot1q <vlan>', d: '(서브인터페이스) 처리할 VLAN 태그 지정', f(v) { const i = cur(this); if (!i.sub) NL.err('서브인터페이스(예: g0/0.10)에서만 사용합니다.'); if (!(+v >= 1 && +v <= 4094)) NL.err('VLAN 1~4094'); i.vlan = +v; } },
    { p: 'ip access-group <n> <dir>', d: 'ACL을 인터페이스에 적용 (in | out)', f(n, dir) { const i = cur(this); dir = dir.toLowerCase(); if (dir === 'in') i.aclIn = +n; else if (dir === 'out') i.aclOut = +n; else NL.err('방향: in 또는 out'); if (!this.acls.has(+n)) this.print(`% 참고: ACL ${n}이 아직 정의되지 않았습니다 (정의 전에는 모두 허용).`); } },
    { p: 'no ip access-group <n> <dir>', f(n, dir) { const i = cur(this); if (dir.toLowerCase() === 'in') i.aclIn = null; else i.aclOut = null; } },
    { p: 'ip nat <side>', d: 'NAT 방향 지정: inside(내부) | outside(외부)', f(s) { s = s.toLowerCase(); if (!['inside', 'outside'].includes(s)) NL.err('inside 또는 outside'); cur(this).nat = s; } },
    { p: 'no ip nat <side>', f() { cur(this).nat = null; } },
    { p: 'description *', f() {} },
  ];
  const POOL = [
    { p: 'network <net> <mask>', d: '임대할 네트워크', f(n, m) { ipOk(n); maskOk(m); this.cli.pool.net = NL.net(n, m); this.cli.pool.mask = m; } },
    { p: 'default-router <ip>', d: '클라이언트에게 알려줄 게이트웨이', f(ip) { this.cli.pool.gw = ipOk(ip); } },
    { p: 'dns-server <ip>', d: '클라이언트에게 알려줄 DNS 서버', f(ip) { this.cli.pool.dns = ipOk(ip); } },
  ];
  const TABLES = { exec: EXEC, config: CONFIG, sub: { 'config-if': IF, 'config-subif': IF, 'dhcp-config': POOL } };

  NL.Router = Router; NL.Firewall = Firewall;
  NL.register('router', Router, 'R', '라우터');
  NL.register('firewall', Firewall, 'FW', '방화벽');
})(typeof window !== 'undefined' ? window : globalThis);
