/* NetLab core — 유틸리티, 이산 사건 시뮬레이터, 장비 기본 클래스, 패킷 해설 */
(function (g) {
  'use strict';
  const NL = (g.NL = {});
  NL.BC = 'ff:ff:ff:ff:ff:ff';

  /* ---------- IP 유틸 ---------- */
  NL.ip2int = (s) => { const p = s.split('.'); return (((+p[0]) << 24) | ((+p[1]) << 16) | ((+p[2]) << 8) | (+p[3])) >>> 0; };
  NL.int2ip = (n) => [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
  NL.isIp = (s) => typeof s === 'string' && /^\d{1,3}(\.\d{1,3}){3}$/.test(s) && s.split('.').every((x) => +x <= 255);
  NL.isMask = (s) => { if (!NL.isIp(s)) return false; const inv = (~NL.ip2int(s)) >>> 0; return (inv & (inv + 1)) === 0; };
  NL.maskLen = (m) => { let n = NL.ip2int(m), c = 0; while (n & 0x80000000) { c++; n = (n << 1) >>> 0; } return c; };
  NL.lenMask = (l) => NL.int2ip(l === 0 ? 0 : (0xffffffff << (32 - l)) >>> 0);
  NL.net = (ip, mask) => NL.int2ip((NL.ip2int(ip) & NL.ip2int(mask)) >>> 0);
  NL.bcast = (ip, mask) => NL.int2ip(((NL.ip2int(ip) & NL.ip2int(mask)) | ~NL.ip2int(mask)) >>> 0);
  NL.inNet = (ip, net, mask) => ((NL.ip2int(ip) & NL.ip2int(mask)) >>> 0) === ((NL.ip2int(net) & NL.ip2int(mask)) >>> 0);
  NL.clone = (o) => JSON.parse(JSON.stringify(o));
  NL.pad = (s, n) => { s = String(s); return s.length >= n ? s + ' ' : s + ' '.repeat(n - s.length); };
  NL.randMac = () => { const h = () => Math.floor(Math.random() * 256).toString(16).padStart(2, '0'); return `de:ad:${h()}:${h()}:${h()}:${h()}`; };
  NL.err = (msg) => { throw { cli: true, msg }; };

  /* ---------- 패킷 해설 ---------- */
  NL.kind = (f) => {
    if (f.type === 'ARP') return 'ARP';
    if (f.type !== 'IPv4') return 'DATA';
    const p = f.payload;
    if (p.proto === 'ICMP') return 'ICMP';
    if (p.proto === 'TCP') return 'TCP';
    if (p.proto === 'UDP') { const d = p.payload.data; return d && d.app ? d.app : 'UDP'; }
    return 'DATA';
  };
  NL.flags = (fl) => ['syn', 'ack', 'fin', 'rst', 'psh'].filter((k) => fl[k]).map((k) => k.toUpperCase());
  const ICMP_NAMES = { 8: 'Echo Request', 0: 'Echo Reply', 11: 'Time Exceeded', 3: 'Destination Unreachable' };
  const UNREACH = { 0: '네트워크 도달 불가', 1: '호스트 도달 불가', 3: '포트 도달 불가', 13: '관리상 차단(ACL)' };
  NL.icmpName = (m) => (ICMP_NAMES[m.type] || 'ICMP ' + m.type) + (m.type === 3 ? ` (${UNREACH[m.code] || 'code ' + m.code})` : '');
  NL.brief = (f) => {
    if (f.type === 'ARP') {
      const a = f.payload;
      return a.op === 'request' ? `ARP 요청: "${a.tpa}의 MAC 주소는?" (보낸이 ${a.spa})` : `ARP 응답: "${a.spa}는 ${a.sha}에 있다"`;
    }
    if (f.type !== 'IPv4') return '데이터 프레임';
    const p = f.payload, s = p.payload;
    if (p.proto === 'ICMP') return `ICMP ${NL.icmpName(s)}: ${p.src} → ${p.dst}`;
    if (p.proto === 'TCP') return `TCP ${p.src}:${s.sport} → ${p.dst}:${s.dport} [${NL.flags(s.flags).join(',')}]`;
    if (p.proto === 'UDP') {
      const d = s.data;
      if (d && d.app === 'DHCP') return `DHCP ${d.op} (클라이언트 ${d.chaddr})`;
      if (d && d.app === 'DNS') return d.qr === 'query' ? `DNS 질의: ${d.name}` : `DNS 응답: ${d.name} = ${d.answer || '없음'}`;
      return `UDP ${p.src}:${s.sport} → ${p.dst}:${s.dport}`;
    }
    return 'IP 패킷';
  };
  NL.shortLabel = (f) => {
    if (f.type === 'ARP') return f.payload.op === 'request' ? 'ARP?' : 'ARP!';
    if (f.type !== 'IPv4') return 'DATA';
    const p = f.payload, s = p.payload;
    if (p.proto === 'ICMP') return ({ 8: 'Echo', 0: 'Reply', 11: 'TTL✗', 3: 'Unreach' })[s.type] || 'ICMP';
    if (p.proto === 'TCP') return NL.flags(s.flags).join('+') || 'TCP';
    if (p.proto === 'UDP') { const d = s.data; if (d && d.app === 'DHCP') return d.op; if (d && d.app === 'DNS') return 'DNS'; return 'UDP'; }
    return 'IP';
  };
  /* 계층별 헤더 디코드 (이벤트 패널의 "패킷 해부"에 사용) */
  NL.layers = (f) => {
    const L = [];
    const l2 = [['출발지 MAC', f.src], ['목적지 MAC', f.dst + (f.dst === NL.BC ? '  ← 브로드캐스트(같은 LAN 전체)' : '')],
      ['EtherType', f.type === 'ARP' ? '0x0806 (ARP)' : '0x0800 (IPv4)']];
    if (f.vlan != null) l2.push(['802.1Q VLAN 태그', 'VLAN ' + f.vlan + '  ← 트렁크 구간에서만 붙는 태그']);
    L.push({ name: 'L2 · 이더넷 프레임', fields: l2 });
    if (f.type === 'ARP') {
      const a = f.payload;
      L.push({ name: 'ARP', fields: [['Opcode', a.op === 'request' ? '1 (요청)' : '2 (응답)'], ['보낸이 MAC (SHA)', a.sha], ['보낸이 IP (SPA)', a.spa],
        ['대상 MAC (THA)', a.tha + (a.op === 'request' ? '  ← 아직 모름' : '')], ['대상 IP (TPA)', a.tpa]] });
      return L;
    }
    if (f.type !== 'IPv4') return L;
    const p = f.payload, s = p.payload;
    L.push({ name: 'L3 · IPv4 헤더', fields: [['출발지 IP', p.src], ['목적지 IP', p.dst], ['TTL', p.ttl + '  ← 라우터를 지날 때마다 1 감소'],
      ['프로토콜', ({ ICMP: '1 (ICMP)', TCP: '6 (TCP)', UDP: '17 (UDP)' })[p.proto] || p.proto]] });
    if (p.proto === 'ICMP') {
      const fl = [['Type / Code', `${s.type} / ${s.code}  (${NL.icmpName(s)})`]];
      if (s.id != null) fl.push(['Identifier / Sequence', `${s.id} / ${s.seq}`]);
      if (s.orig) fl.push(['원본 패킷', `${s.orig.src} → ${s.orig.dst} (${s.orig.proto})  ← 오류를 일으킨 패킷`]);
      L.push({ name: 'L3 · ICMP', fields: fl });
    } else if (p.proto === 'TCP') {
      L.push({ name: 'L4 · TCP 세그먼트', fields: [['출발지 포트', s.sport], ['목적지 포트', s.dport], ['Sequence 번호', s.seq], ['Ack 번호', s.flags.ack ? s.ack : '-'],
        ['플래그', NL.flags(s.flags).join(', ')]] });
      if (s.data) L.push({ name: 'L7 · 응용 데이터', fields: [['내용', s.data]] });
    } else if (p.proto === 'UDP') {
      L.push({ name: 'L4 · UDP 데이터그램', fields: [['출발지 포트', s.sport], ['목적지 포트', s.dport]] });
      const d = s.data;
      if (d && d.app === 'DHCP') {
        const fl = [['메시지', d.op], ['클라이언트 MAC (chaddr)', d.chaddr], ['트랜잭션 ID', d.xid]];
        if (d.yiaddr) fl.push(['할당 IP (yiaddr)', d.yiaddr]);
        if (d.mask) fl.push(['서브넷 마스크', d.mask]);
        if (d.gw) fl.push(['기본 게이트웨이', d.gw]);
        if (d.dns) fl.push(['DNS 서버', d.dns]);
        if (d.server) fl.push(['DHCP 서버 ID', d.server]);
        if (d.requested) fl.push(['요청 IP', d.requested]);
        L.push({ name: 'L7 · DHCP', fields: fl });
      } else if (d && d.app === 'DNS') {
        L.push({ name: 'L7 · DNS', fields: [['종류', d.qr === 'query' ? '질의' : '응답'], ['이름', d.name], ['응답(A 레코드)', d.answer || '-']] });
      } else if (d) L.push({ name: 'L7 · 데이터', fields: [['내용', typeof d === 'string' ? d : JSON.stringify(d)]] });
    }
    return L;
  };

  /* ---------- IOS 스타일 명령 매처 ---------- */
  // 패턴 단어는 접두어만 입력해도 인정 (sh ip int br). <x> 는 인자, * 는 나머지 전부.
  NL.match = (tk, pattern) => {
    const pw = pattern.split(' '), args = [];
    for (let i = 0; i < pw.length; i++) {
      const w = pw[i];
      if (w === '*') { args.push(tk.slice(i)); return args; }
      const t = tk[i];
      if (t === undefined) return null;
      if (w[0] === '<') args.push(t);
      else if (!w.startsWith(t.toLowerCase())) return null;
    }
    return tk.length === pw.length ? args : null;
  };
  NL.runCmd = (table, tk, ctx) => {
    for (const c of table) {
      if (c.only && !c.only(ctx)) continue;
      const a = NL.match(tk, c.p);
      if (a) { c.f.apply(ctx, a); return true; }
    }
    return false;
  };
  NL.ifName = (s) => {
    const m = /^([a-z]+)\s*(\d+\/\d+)(\.\d+)?$/i.exec(s.trim());
    if (!m) return null;
    const c = m[1][0].toLowerCase();
    const pre = c === 'f' ? 'Fa' : c === 'g' ? 'Gi' : c === 'e' ? 'eth' : null;
    return pre ? pre + m[2] + (m[3] || '') : null;
  };
  const PROMPT = { user: '>', priv: '#', config: '(config)#', 'config-if': '(config-if)#', 'config-subif': '(config-subif)#', 'config-vlan': '(config-vlan)#', 'dhcp-config': '(dhcp-config)#' };
  NL.iosPrompt = (dev) => dev.name + (PROMPT[dev.cli.mode] || '#');
  NL.iosExec = (dev, line) => {
    line = line.trim();
    if (!line || line[0] === '!') return;
    const tk = line.split(/\s+/), t0 = tk[0].toLowerCase(), cli = dev.cli, T = dev.cliTables();
    const m = cli.mode, top = m === 'user' || m === 'priv';
    const bad = () => dev.print('% 인식할 수 없는 명령입니다. "?" 를 입력하면 현재 모드에서 쓸 수 있는 명령을 볼 수 있습니다.');
    try {
      if (t0 === '?' || t0 === 'help') {
        const list = top ? T.exec : (T.sub[m] || []).concat(T.config);
        dev.print(`[현재 모드: ${m}] 사용 가능한 명령 (단어는 앞부분만 입력해도 됩니다. 예: sh ip int br)`);
        if (m === 'user') dev.print('  ' + NL.pad('enable', 46) + '관리자(privileged) 모드로 진입');
        if (m === 'priv') dev.print('  ' + NL.pad('configure terminal', 46) + '설정 모드로 진입');
        list.filter((c) => !c.only || c.only(dev)).forEach((c) => dev.print('  ' + NL.pad(c.p.replace(' *', ' ...'), 46) + (c.d || '')));
        if (!top) dev.print('  ' + NL.pad('exit / end / do <show 명령>', 46) + '한 단계 위로 / 설정 종료 / 설정 모드에서 show 실행');
        return;
      }
      if (t0 === 'end') { if (!top) cli.mode = 'priv'; return; }
      if (t0.length >= 2 && 'exit'.startsWith(t0)) {
        cli.mode = m === 'config' ? 'priv' : top ? 'user' : 'config';
        return;
      }
      if (top) {
        if (t0.length >= 2 && 'enable'.startsWith(t0)) { cli.mode = 'priv'; return; }
        if (t0.length >= 3 && 'disable'.startsWith(t0)) { cli.mode = 'user'; return; }
        if (NL.match(tk, 'configure terminal') || (tk.length === 1 && t0.length >= 4 && 'configure'.startsWith(t0))) {
          if (m === 'user') return dev.print('% 권한이 없습니다. 먼저 enable 을 입력해 관리자 모드(#)로 들어가세요.');
          cli.mode = 'config';
          dev.print('설정 모드입니다. 한 줄에 하나씩 명령을 입력하세요. 끝내려면 end.');
          return;
        }
        if (NL.runCmd(T.exec, tk, dev)) return;
        return bad();
      }
      if (t0 === 'do') { if (!NL.runCmd(T.exec, tk.slice(1), dev)) bad(); return; }
      if (m !== 'config' && T.sub[m] && NL.runCmd(T.sub[m], tk, dev)) return;
      cli.mode = 'config';
      if (NL.runCmd(T.config, tk, dev)) return;
      cli.mode = m;
      bad();
    } catch (e) {
      if (e && e.cli) dev.print('% ' + e.msg); else throw e;
    }
  };

  /* ---------- 시뮬레이터 ---------- */
  class Sim {
    constructor() { this.onEvent = null; this.onTerm = null; this.linkDelay = 2; this.reset(); }
    reset() {
      this.time = 0; this.q = []; this.seq = 0; this.devices = []; this.links = []; this.transits = [];
      this.events = []; this.evId = 0; this.macN = 0; this.linkId = 0;
    }
    newMac() { const h = (++this.macN).toString(16).padStart(6, '0'); return `00:1a:2b:${h.slice(0, 2)}:${h.slice(2, 4)}:${h.slice(4, 6)}`; }
    schedule(dt, fn) {
      const e = { t: this.time + dt, s: this.seq++, fn, cancelled: false };
      let i = this.q.length;
      while (i > 0 && this.q[i - 1].t > e.t) i--;
      this.q.splice(i, 0, e);
      return e;
    }
    advanceTo(t) {
      let guard = 0;
      while (this.q.length && this.q[0].t <= t) {
        const e = this.q.shift();
        if (e.t > this.time) this.time = e.t;
        if (!e.cancelled) e.fn();
        if (++guard > 50000) break;
      }
      if (t > this.time) this.time = t;
      this.transits = this.transits.filter((x) => x.t1 > this.time);
    }
    runAll(max) { let n = 0; max = max || 200000; while (this.q.length && n++ < max) this.advanceTo(this.q[0].t); }
    log(ev) {
      ev.t = this.time; ev.id = ++this.evId;
      this.events.push(ev);
      if (this.events.length > 3000) this.events.splice(0, 500);
      if (this.onEvent) this.onEvent(ev);
    }
    transmit(port, frame) {
      if (!port.link || port.shutdown || port.errDisabled) return false;
      if (this.q.length > 8000) return false; // 폭주 방지
      const link = port.link, peer = link.a === port ? link.b : link.a;
      const f = NL.clone(frame);
      const start = Math.max(this.time, port._free || 0);
      port._free = start + 0.55; // 같은 포트에서 연속 전송 시 약간 간격 (직렬화)
      const tr = { link, from: port, to: peer, frame: f, t0: start, t1: start + this.linkDelay };
      this.transits.push(tr);
      this.schedule(tr.t1 - this.time, () => {
        if (port.link !== link || peer.shutdown || peer.errDisabled) return;
        peer.dev.receive(peer, f);
      });
      return true;
    }
    /* 토폴로지 */
    addDevice(type, name, x, y) {
      const T = NL.types[type];
      if (!T) throw new Error('unknown type ' + type);
      if (!name) { let n = 1; while (this.dev(T.prefix + n)) n++; name = T.prefix + n; }
      const d = new T.cls(this, type, name, x || 100, y || 100);
      this.devices.push(d);
      return d;
    }
    dev(name) { return this.devices.find((d) => d.name.toLowerCase() === String(name).toLowerCase()); }
    connect(pa, pb) {
      if (pa.link || pb.link || pa.dev === pb.dev) return null;
      const l = { id: ++this.linkId, a: pa, b: pb };
      pa.link = l; pb.link = l; this.links.push(l);
      return l;
    }
    disconnect(l) { l.a.link = null; l.b.link = null; this.links = this.links.filter((x) => x !== l); this.transits = this.transits.filter((t) => t.link !== l); }
    removeDevice(d) { d.ports.forEach((p) => p.link && this.disconnect(p.link)); this.devices = this.devices.filter((x) => x !== d); }
    export() {
      return { v: 1,
        devices: this.devices.map((d) => ({ type: d.type, name: d.name, x: Math.round(d.x), y: Math.round(d.y), config: d.runningConfig() })),
        links: this.links.map((l) => [l.a.dev.name, l.a.name, l.b.dev.name, l.b.name]) };
    }
    import(data) {
      this.reset();
      data.devices.forEach((o) => { const d = this.addDevice(o.type, o.name, o.x, o.y); d.applyConfig(o.config || []); });
      data.links.forEach((l) => { const a = this.dev(l[0]), b = this.dev(l[2]); if (a && b && a.port(l[1]) && b.port(l[3])) this.connect(a.port(l[1]), b.port(l[3])); });
      this.events = []; this.q = []; this.transits = []; this.time = 0;
      this.devices.forEach((d) => { d.term = []; });
    }
  }
  NL.Sim = Sim;

  class Device {
    constructor(sim, type, name, x, y) { this.sim = sim; this.type = type; this.name = name; this.x = x; this.y = y; this.ports = []; this.term = []; this.silent = false; }
    addPort(name) { const p = { name, dev: this, link: null, mac: this.sim.newMac(), shutdown: false, errDisabled: false }; this.ports.push(p); return p; }
    port(name) { const n = (NL.ifName(name) || name).toLowerCase(); return this.ports.find((p) => p.name.toLowerCase() === n); }
    freePorts() { return this.ports.filter((p) => !p.link); }
    ev(kind, dir, title, why, frame) { this.sim.log({ dev: this.name, kind, dir, title, why: why || '', frame: frame ? NL.clone(frame) : null }); }
    print(s) {
      if (this.silent) return;
      String(s).split('\n').forEach((l) => this.term.push(l));
      if (this.term.length > 1500) this.term.splice(0, 300);
      if (this.sim.onTerm) this.sim.onTerm(this);
    }
    applyConfig(lines) {
      this.silent = true;
      if (this.cli) this.cli.mode = 'config';
      lines.forEach((l) => { try { this.exec(l); } catch (e) { /* 잘못된 줄은 건너뜀 */ } });
      if (this.cli) this.cli.mode = 'user';
      this.silent = false;
    }
  }
  NL.Device = Device;
  NL.types = {};
  NL.register = (type, cls, prefix, label) => { NL.types[type] = { cls, prefix, label }; };
})(typeof window !== 'undefined' ? window : globalThis);
