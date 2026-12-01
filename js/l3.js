/* NetLab L3 — IP 스택(ARP/IP/ICMP), 호스트(TCP/UDP/DHCP/DNS/HTTP) */
(function (g) {
  'use strict';
  const NL = g.NL;

  class L3Device extends NL.Device {
    constructor(sim, type, name, x, y) {
      super(sim, type, name, x, y);
      this.ifaces = []; this.arp = new Map(); this.routes = []; this.pending = new Map();
      this.forwarding = false; this.sessions = new Map(); this.probeId = 1; this.udp = new Map(); this.defTtl = 64;
    }
    addIface(name, shutdown) {
      const port = this.addPort(name); port.shutdown = !!shutdown;
      const i = { name, port, mac: port.mac, ip: null, mask: null, vlan: null, nat: null, aclIn: null, aclOut: null };
      this.ifaces.push(i); return i;
    }
    iface(name) { const n = (NL.ifName(name) || name).toLowerCase(); return this.ifaces.find((i) => i.name.toLowerCase() === n); }
    ifaceFor(port, vlan) { const v = vlan == null ? null : vlan; return this.ifaces.find((i) => i.port === port && (i.vlan == null ? null : i.vlan) === v); }
    ifUp(i) { return !!(i.ip && !i.port.shutdown && i.port.link); }
    isMyIp(ip) { return this.ifaces.some((i) => i.ip === ip); }
    ownsIp(ip, iface) { return iface.ip === ip; }
    mk(iface, dst, type, payload, meta) { const f = { src: iface.mac, dst, type, vlan: iface.vlan == null ? null : iface.vlan, payload }; if (meta) Object.assign(f, meta); return f; }
    pf(pkt, iface) { return { src: iface ? iface.mac : '(미정)', dst: '(다음 홉 MAC — ARP로 확인)', type: 'IPv4', vlan: null, payload: pkt }; }

    /* ----- 라우팅 테이블 조회: Longest Prefix Match ----- */
    connectedFor(ip) { return this.ifaces.find((i) => this.ifUp(i) && NL.inNet(ip, i.ip, i.mask)); }
    lookup(dst) {
      let best = null;
      for (const i of this.ifaces) {
        if (!this.ifUp(i) || !NL.inNet(dst, i.ip, i.mask)) continue;
        const len = NL.maskLen(i.mask);
        if (!best || len > best.len) best = { iface: i, nh: dst, len, type: 'C' };
      }
      for (const r of this.routes) {
        if (!NL.inNet(dst, r.net, r.mask)) continue;
        const len = NL.maskLen(r.mask), i = this.connectedFor(r.gw);
        if (i && (!best || len > best.len)) best = { iface: i, nh: r.gw, len, type: 'S' };
      }
      return best;
    }

    /* ----- 송신 ----- */
    originate(pkt, note) {
      const r = this.lookup(pkt.dst);
      if (pkt.ttl == null) pkt.ttl = this.defTtl;
      if (!r) {
        this.ev('IP', 'drop', `경로 없음 — ${pkt.dst}로 보낼 수 없음`,
          `라우팅 테이블에 목적지 ${pkt.dst}와 일치하는 경로가 없습니다. 호스트라면 IP/서브넷 마스크/기본 게이트웨이를, 라우터라면 show ip route 로 경로를 확인하세요.`, this.pf(pkt));
        return false;
      }
      if (!pkt.src) pkt.src = r.iface.ip;
      this.resolveAndSend(r.iface, r.nh, pkt, null, note);
      return true;
    }
    resolveAndSend(iface, nh, pkt, inIf, note) {
      const e = this.arp.get(nh);
      if (e) return this.sendFrame(iface, nh, e.mac, pkt, note);
      let p = this.pending.get(nh);
      if (!p) { p = { iface, pkts: [], cbs: [], tries: 0 }; this.pending.set(nh, p); this.arpRequest(p, nh, pkt.dst); }
      p.pkts.push({ pkt, inIf, note });
    }
    sendFrame(iface, nh, mac, pkt, note) {
      const f = this.mk(iface, mac, 'IPv4', pkt, pkt._atk ? { _atk: true } : null);
      const direct = nh === pkt.dst;
      this.ev(NL.kind(f), 'tx', (note && note.title) || NL.brief(f),
        ((note && note.why) ? note.why + '\n' : '') +
        `[캡슐화] 목적지 IP ${pkt.dst}는 ${direct ? '같은 네트워크에 있으므로 직접' : `다른 네트워크이므로 다음 홉(게이트웨이) ${nh}에게`} 보냅니다. ` +
        `ARP 캐시에서 ${nh}의 MAC(${mac})을 찾아 이더넷 프레임의 목적지 MAC으로 넣었습니다.${direct ? '' : ' (목적지 IP는 그대로, 목적지 MAC만 게이트웨이의 것!)'}`, f);
      this.sim.transmit(iface.port, f);
    }
    arpRequest(p, nh, finalDst) {
      p.tries++;
      const i = p.iface;
      const f = this.mk(i, NL.BC, 'ARP', { op: 'request', sha: i.mac, spa: i.ip, tha: '00:00:00:00:00:00', tpa: nh });
      const direct = !finalDst || finalDst === nh;
      this.ev('ARP', 'tx', `ARP 요청 브로드캐스트: "${nh}의 MAC 주소는?"${p.tries > 1 ? ` (재시도 ${p.tries}/3)` : ''}`,
        (direct ? `목적지 ${nh}는 내 서브넷(${NL.net(i.ip, i.mask)}/${NL.maskLen(i.mask)})과 같은 네트워크입니다. `
                : `목적지 ${finalDst}는 내 서브넷 밖이므로 게이트웨이 ${nh}에게 보내야 합니다. `) +
        `그런데 이더넷으로 보내려면 MAC 주소가 필요한데 ARP 캐시에 ${nh}가 없습니다. 그래서 목적지 MAC을 ff:ff:ff:ff:ff:ff(브로드캐스트)로 하여 LAN 전체에 물어봅니다. 보내려던 IP 패킷은 응답이 올 때까지 큐에서 대기합니다.`, f);
      this.sim.transmit(i.port, f);
      p.timer = this.sim.schedule(600, () => {
        if (this.pending.get(nh) !== p) return;
        if (p.tries >= 3) {
          this.pending.delete(nh);
          this.ev('ARP', 'drop', `ARP 실패: ${nh}가 응답하지 않음`, `ARP 요청을 3번 보냈지만 응답이 없습니다. 상대 장비가 꺼져 있거나, IP가 틀렸거나, 케이블/VLAN이 다르거나, 보안 기능(DAI 등)에 막혔을 수 있습니다. 대기 중이던 패킷은 폐기됩니다.`);
          p.pkts.forEach((x) => this.onArpFail(x.pkt, x.inIf));
          p.cbs.forEach((cb) => cb(null));
        } else this.arpRequest(p, nh, finalDst);
      });
    }
    arpQuery(ip, cb) { // 콜백 방식 ARP 조회
      const e = this.arp.get(ip);
      if (e) return cb(e.mac);
      const i = this.connectedFor(ip);
      if (!i) return cb(null);
      let p = this.pending.get(ip);
      if (!p) { p = { iface: i, pkts: [], cbs: [], tries: 0 }; this.pending.set(ip, p); this.arpRequest(p, ip); }
      p.cbs.push(cb);
    }
    onArpFail(pkt, inIf) {
      if (inIf) return this.icmpError(3, 1, pkt, inIf);
      if (pkt.proto === 'ICMP' && pkt.payload.type === 8) {
        const s = this.sessions.get(pkt.payload.id);
        if (s) this.probeResult(s, pkt.payload.seq, { type: 'arpfail' });
      }
    }

    /* ----- 수신 ----- */
    receive(port, frame) {
      const iface = this.ifaceFor(port, frame.vlan);
      if (!iface) return;
      if (frame.dst !== iface.mac && frame.dst !== NL.BC) { if (this.onForeign) this.onForeign(iface, frame); return; }
      if (frame.type === 'ARP') this.rxArp(iface, frame);
      else if (frame.type === 'IPv4') this.rxIp(iface, frame.payload, frame);
    }
    rxArp(iface, frame) {
      const a = frame.payload;
      if (!iface.ip) return;
      const forMe = this.ownsIp(a.tpa, iface), known = this.arp.get(a.spa);
      if (a.spa !== '0.0.0.0' && (forMe || known)) {
        if (known && known.static) {
          if (known.mac !== a.sha) this.ev('SEC', 'info', `정적 ARP 항목 보호: ${a.spa}`, `${a.spa}의 MAC을 ${a.sha}로 바꾸려는 ARP가 왔지만, 정적(static) 항목(${known.mac})이라 무시했습니다. 정적 ARP는 ARP 스푸핑 방어책 중 하나입니다.`, frame);
        } else {
          if (known && known.mac !== a.sha) this.ev('ARP', 'info', `⚠ ARP 캐시 변경: ${a.spa}  ${known.mac} → ${a.sha}`, `같은 IP의 MAC 주소가 바뀌었습니다. 장비 교체일 수도 있지만 ARP 스푸핑의 전형적인 징후입니다. ARP에는 인증이 없어서 누구든 "그 IP는 나야"라고 주장하면 믿어버립니다.`, frame);
          this.arp.set(a.spa, { mac: a.sha, static: false });
        }
      }
      if (a.op === 'request') {
        if (forMe) {
          const r = this.mk(iface, a.sha, 'ARP', { op: 'reply', sha: iface.mac, spa: a.tpa, tha: a.sha, tpa: a.spa });
          this.ev('ARP', 'tx', `ARP 응답(유니캐스트): "${a.tpa}는 ${iface.mac}"`,
            `브로드캐스트로 받은 ARP 요청의 대상 IP(${a.tpa})가 내 IP입니다. ① 요청자(${a.spa} = ${a.sha})를 내 ARP 캐시에 기록하고 ② 내 MAC을 담은 ARP 응답을 요청자에게만(유니캐스트) 보냅니다.`, r);
          this.sim.transmit(iface.port, r);
        } else if (this.type !== 'router' && this.type !== 'firewall') {
          this.ev('ARP', 'drop', `ARP 요청 무시 (찾는 IP ${a.tpa} ≠ 내 IP)`, `브로드캐스트라서 프레임은 받았지만, 찾는 대상이 내가 아니므로 응답하지 않고 버립니다. 브로드캐스트는 LAN의 모든 장비 CPU를 깨우기 때문에, 브로드캐스트 도메인이 너무 크면 성능이 떨어집니다(→ VLAN으로 분리).`, frame);
        }
      } else if (forMe || frame.dst === iface.mac) {
        this.ev('ARP', 'rx', `ARP 응답 수신: ${a.spa} = ${a.sha} → ARP 캐시에 저장`, `이제 ${a.spa}의 MAC 주소를 알았습니다. 큐에서 기다리던 IP 패킷을 이 MAC을 목적지로 하는 프레임에 담아 전송합니다.`, frame);
      }
      const e = this.arp.get(a.spa), p = this.pending.get(a.spa);
      if (p && e) {
        this.pending.delete(a.spa);
        if (p.timer) p.timer.cancelled = true;
        p.pkts.forEach((x) => this.sendFrame(p.iface, a.spa, e.mac, x.pkt, x.note));
        p.cbs.forEach((cb) => cb(e.mac));
      }
    }
    preRoute() { return true; }
    postRoute(inIf, outIf, pkt) { return pkt; }
    acceptExtra() { return false; }
    rxIp(iface, pkt, frame) {
      if (!this.preRoute(iface, pkt, frame)) return;
      const local = this.isMyIp(pkt.dst) || pkt.dst === '255.255.255.255' || (iface.ip && pkt.dst === NL.bcast(iface.ip, iface.mask)) || this.acceptExtra(iface, pkt);
      if (local) return this.deliver(iface, pkt, frame);
      if (this.forwarding) return this.forward(iface, pkt, frame);
    }
    forward(inIf, pkt) {
      if (pkt.ttl <= 1) {
        this.ev('ICMP', 'drop', `TTL 만료 → 패킷 폐기 + ICMP Time Exceeded 전송`, `도착한 패킷의 TTL이 ${pkt.ttl}이라 더 이상 전달할 수 없습니다. TTL은 라우팅 루프에서 패킷이 영원히 도는 것을 막는 안전장치입니다. 출발지(${pkt.src})에게 ICMP Type 11을 보내 알려줍니다. traceroute는 바로 이 동작을 이용합니다.`, this.pf(pkt, inIf));
        return this.icmpError(11, 0, pkt, inIf);
      }
      const r = this.lookup(pkt.dst);
      if (!r) {
        this.ev('IP', 'drop', `라우팅 실패: ${pkt.dst}로 가는 경로 없음 → 폐기`, `라우팅 테이블에 ${pkt.dst}와 일치하는 경로(연결된 네트워크, 정적 경로, 기본 경로)가 없습니다. 출발지에 ICMP Destination Unreachable을 보냅니다. 라우팅은 "가는 길"과 "돌아오는 길"이 모두 있어야 통신이 됩니다.`, this.pf(pkt, inIf));
        return this.icmpError(3, 0, pkt, inIf);
      }
      let out = NL.clone(pkt); out.ttl = pkt.ttl - 1;
      out = this.postRoute(inIf, r.iface, out);
      if (!out) return;
      this.resolveAndSend(r.iface, r.nh, out, inIf, {
        title: `라우팅: ${pkt.dst} → ${r.iface.name}로 포워딩 (TTL ${pkt.ttl}→${out.ttl})`,
        why: `[L3 포워딩] 목적지 IP ${pkt.dst}를 라우팅 테이블에서 조회(Longest Prefix Match) → ${r.type === 'C' ? '직접 연결된 네트워크' : `정적 경로, 다음 홉 ${r.nh}`} (출구 ${r.iface.name}). TTL을 1 줄이고, L2 헤더(출발지/목적지 MAC)를 새로 씌웁니다. IP 주소는 ${out.src !== pkt.src ? 'NAT로 변환되었습니다' : '바뀌지 않습니다'}.`,
      });
    }
    icmpError(type, code, orig, inIf) {
      if (orig.proto === 'ICMP' && ![8, 0].includes(orig.payload.type)) return;
      if (!NL.isIp(orig.src) || orig.src === '0.0.0.0' || orig.dst === '255.255.255.255') return;
      const p = orig.payload;
      const o = { src: orig.src, dst: orig.dst, proto: orig.proto, id: p.id, seq: p.seq, sport: p.sport, dport: p.dport };
      const m = { type, code, orig: o };
      this.originate({ src: (inIf && inIf.ip) || undefined, dst: orig.src, ttl: 255, proto: 'ICMP', payload: m }, { title: `ICMP ${NL.icmpName(m)} → ${orig.src}` });
    }
    deliver(iface, pkt, frame) {
      if (pkt.proto === 'ICMP') return this.rxIcmp(iface, pkt, frame);
      if (pkt.proto === 'UDP') {
        const h = this.udp.get(pkt.payload.dport);
        if (h) return h(pkt, iface, frame);
        if (this.isMyIp(pkt.dst)) this.icmpError(3, 3, pkt, iface);
        return;
      }
      if (pkt.proto === 'TCP' && this.rxTcp && this.isMyIp(pkt.dst)) this.rxTcp(iface, pkt, frame);
    }
    rxIcmp(iface, pkt, frame) {
      const m = pkt.payload;
      if (m.type === 8) {
        this.ev('ICMP', 'rx', `ICMP Echo Request 수신 (from ${pkt.src})`, `목적지 MAC이 내 MAC → 프레임을 받아들이고, 목적지 IP가 내 IP → 상위 계층(ICMP)으로 올립니다. Echo Request(Type 8)에는 같은 Identifier/Sequence로 Echo Reply(Type 0)를 돌려줘야 합니다.`, frame);
        this.originate({ src: this.isMyIp(pkt.dst) ? pkt.dst : iface.ip, dst: pkt.src, proto: 'ICMP', payload: { type: 0, code: 0, id: m.id, seq: m.seq, data: m.data } },
          { title: `ICMP Echo Reply → ${pkt.src}`, why: `받은 Echo Request에 대한 응답입니다. 출발지/목적지 IP를 뒤바꾸고 Type을 0으로 바꿔 보냅니다.` });
      } else if (m.type === 0) {
        const s = this.sessions.get(m.id);
        if (s) { this.ev('ICMP', 'rx', `ICMP Echo Reply 수신 (from ${pkt.src}) — 통신 성공`, `보냈던 Echo Request(id=${m.id}, seq=${m.seq})의 응답이 돌아왔습니다. 왕복 시간(RTT)을 계산해 출력합니다.`, frame); this.probeResult(s, m.seq, { type: 'reply', from: pkt.src, ttl: pkt.ttl }); }
      } else if (m.orig && m.orig.proto === 'ICMP') {
        const s = this.sessions.get(m.orig.id);
        if (s) { this.ev('ICMP', 'rx', `ICMP 오류 수신: ${NL.icmpName(m)} (from ${pkt.src})`, `중간 장비 ${pkt.src}가 내 패킷을 전달하지 못했다고 알려왔습니다.`, frame); this.probeResult(s, m.orig.seq, { type: 'error', from: pkt.src, icmp: m }); }
      }
    }

    /* ----- ping / traceroute ----- */
    ping(dst, o) {
      o = o || {};
      const s = { id: this.probeId++, dst, count: o.count || 4, seq: 0, recv: 0, rtts: [], done: o.done };
      this.sessions.set(s.id, s);
      this.print(`\n${dst}에 Ping을 보냅니다 (32바이트 데이터, ${s.count}회):`);
      this.probeNext(s);
    }
    trace(dst) {
      const s = { id: this.probeId++, dst, trace: true, seq: 0, misses: 0 };
      this.sessions.set(s.id, s);
      this.print(`\n${dst}까지의 경로를 추적합니다 (최대 30홉). TTL을 1부터 1씩 늘려가며 보냅니다:`);
      this.probeNext(s);
    }
    probeNext(s) {
      if (s.trace ? (s.seq >= 30 || s.misses >= 3 || s.finished) : s.seq >= s.count) {
        this.sessions.delete(s.id);
        if (s.trace) this.print(s.finished ? '추적 완료.\n' : '추적 중단 (연속 응답 없음).\n');
        else {
          const lost = s.count - s.recv, avg = s.rtts.length ? Math.round(s.rtts.reduce((a, b) => a + b, 0) / s.rtts.length) : 0;
          this.print(`\n${s.dst} Ping 통계: 보냄 = ${s.count}, 받음 = ${s.recv}, 손실 = ${lost} (${Math.round((lost / s.count) * 100)}% 손실)` + (s.recv ? `\n  왕복 시간: 평균 = ${avg}ms\n` : '\n'));
        }
        if (s.done) s.done(s);
        return;
      }
      s.seq++; s.t0 = this.sim.time; s.waiting = true;
      const seq = s.seq;
      const pkt = { dst: s.dst, ttl: s.trace ? s.seq : this.defTtl, proto: 'ICMP', payload: { type: 8, code: 0, id: s.id, seq, data: 'abcdefghijklmnopqrstuvwabcdefghi' } };
      const ok = this.originate(pkt, { title: `ICMP Echo Request → ${s.dst} (seq=${seq}${s.trace ? ', TTL=' + seq : ''})`,
        why: s.trace ? `traceroute: TTL=${seq}로 보내면 ${seq}번째 라우터에서 TTL이 만료되어 ICMP Time Exceeded가 돌아옵니다. 그 응답의 출발지 IP가 곧 ${seq}번째 홉입니다.`
                     : `ping은 ICMP Echo Request(Type 8)를 보내고 Echo Reply(Type 0)를 기다려 L3 연결성을 확인합니다.` });
      if (!ok) return this.probeResult(s, seq, { type: 'noroute' });
      s.timer = this.sim.schedule(2000, () => this.probeResult(s, seq, { type: 'timeout' }));
    }
    probeResult(s, seq, r) {
      if (!s.waiting || seq !== s.seq) return;
      s.waiting = false; if (s.timer) s.timer.cancelled = true;
      const rtt = Math.max(1, Math.round(this.sim.time - s.t0));
      if (s.trace) {
        const n = String(s.seq).padStart(2, ' ');
        if (r.type === 'reply') { this.print(`${n}   ${rtt} ms   ${r.from}   ← 목적지 도착`); s.finished = true; }
        else if (r.type === 'error' && r.icmp.type === 11) { this.print(`${n}   ${rtt} ms   ${r.from}`); s.misses = 0; }
        else if (r.type === 'error') { this.print(`${n}   ${r.from} 보고: ${NL.icmpName(r.icmp)}`); s.misses = 3; }
        else if (r.type === 'timeout') { this.print(`${n}   *        요청 시간 만료`); s.misses++; }
        else { this.print(`${n}   전송 실패 (${r.type === 'noroute' ? '경로 없음' : 'ARP 실패'})`); s.misses = 3; }
      } else if (r.type === 'reply') { s.recv++; s.rtts.push(rtt); this.print(`${r.from}의 응답: 바이트=32 시간=${rtt}ms TTL=${r.ttl}`); }
      else if (r.type === 'error') this.print(`${r.from}의 응답: ${NL.icmpName(r.icmp)}`);
      else if (r.type === 'timeout') this.print('요청 시간이 만료되었습니다. (응답 없음 — 이벤트 로그에서 어디서 사라졌는지 확인하세요)');
      else if (r.type === 'noroute') this.print('전송 실패: 목적지로 가는 경로가 없습니다. (IP/마스크/게이트웨이 확인)');
      else this.print('대상 호스트에 연결할 수 없습니다. (ARP 응답 없음)');
      this.sim.schedule(250, () => this.probeNext(s));
    }
    arpText() {
      const rows = [...this.arp.entries()].map(([ip, e]) => `  ${NL.pad(ip, 18)}${NL.pad(e.mac, 22)}${e.static ? '정적' : '동적'}`);
      return rows.length ? `  ${NL.pad('IP 주소', 18)}${NL.pad('MAC 주소', 22)}유형\n` + rows.join('\n') : '  (ARP 캐시가 비어 있습니다)';
    }
  }
  NL.L3Device = L3Device;

  /* =================== 호스트 (PC / 서버) =================== */
  class Host extends L3Device {
    constructor(sim, type, name, x, y) {
      super(sim, type, name, x, y);
      this.addIface('eth0');
      this.defTtl = type === 'pc' ? 128 : 64;
      this.dns = null; this.dhcp = null; this.conns = new Map(); this.eph = 49152; this.services = new Map();
      this.backlog = 8; this.synCookies = false; this.dnsRecords = {};
      this.udp.set(68, (pkt) => this.dhcpClientRx(pkt));
      if (type === 'server') { this.addService(80); this.udp.set(53, (pkt) => this.dnsServe(pkt)); }
    }
    get if0() { return this.ifaces[0]; }
    prompt() { return this.name + '> '; }
    acceptExtra(iface, pkt) { return pkt.proto === 'UDP' && pkt.payload.dport === 68; }
    setIp(ip, mask, gw) {
      const i = this.if0; i.ip = ip; i.mask = mask; this.arp.clear();
      this.routes = gw ? [{ net: '0.0.0.0', mask: '0.0.0.0', gw }] : [];
    }
    get gw() { return this.routes.length ? this.routes[0].gw : null; }
    addService(port) {
      const self = this;
      this.services.set(port, { name: port === 80 ? 'http' : port === 22 ? 'ssh' : port === 23 ? 'telnet' : 'tcp',
        onData(c, d) { return port === 80 ? `HTTP/1.1 200 OK | <h1>${self.name} 웹 서버에 오신 것을 환영합니다</h1>` : 'OK'; } });
    }

    /* ----- TCP ----- */
    ck(lport, rip, rport) { return lport + '|' + rip + '|' + rport; }
    isn() { return 1000 * (1 + Math.floor(Math.random() * 9000)); }
    cookie(ip, sp, dp) { let h = 7; for (const ch of ip + ':' + sp + ':' + dp + ':' + this.name) h = (h * 31 + ch.charCodeAt(0)) % 900000; return 100000 + h; }
    tcpSend(c, flags, data, title, why) {
      const fl = Object.assign({ syn: false, ack: false, fin: false, rst: false, psh: false }, flags);
      const seg = { sport: c.lport, dport: c.rport, seq: c.snd, ack: fl.ack ? c.rcv : 0, flags: fl, data: data || '' };
      c.snd += (fl.syn || fl.fin ? 1 : 0) + (data ? data.length : 0);
      this.originate({ src: c.lip, dst: c.rip, proto: 'TCP', payload: seg }, { title, why });
    }
    connect(rip, rport, h) {
      const r = this.lookup(rip);
      if (!r) { this.ev('IP', 'drop', `경로 없음 — ${rip}`, '기본 게이트웨이가 설정되지 않았거나 인터페이스가 내려가 있습니다.'); h.fail && h.fail('noroute'); return null; }
      const c = { lip: r.iface.ip, lport: this.eph++, rip, rport, state: 'SYN_SENT', snd: this.isn(), rcv: 0, h };
      const key = this.ck(c.lport, rip, rport);
      this.conns.set(key, c);
      this.tcpSend(c, { syn: true }, '', `TCP SYN → ${rip}:${rport}  (3-way handshake ①)`,
        `TCP는 데이터를 보내기 전에 연결부터 맺습니다. 클라이언트가 SYN 플래그와 초기 순서번호(ISN=${c.snd})를 보냅니다. 출발지 포트 ${c.lport}는 OS가 임의로 고른 임시(ephemeral) 포트입니다.`);
      c.timer = this.sim.schedule(3000, () => { if (c.state === 'SYN_SENT' && this.conns.get(key) === c) { this.conns.delete(key); h.fail && h.fail('timeout'); } });
      return c;
    }
    tcpClose(c) {
      if (c.state !== 'ESTABLISHED') return;
      this.tcpSend(c, { fin: true, ack: true }, '', `TCP FIN → ${c.rip}:${c.rport}  (연결 종료 ①)`, `보낼 데이터가 끝났으므로 FIN으로 연결 종료를 요청합니다. TCP 종료는 양쪽이 각각 FIN을 보내고 ACK를 받는 4-way handshake입니다.`);
      c.state = 'FIN_WAIT';
    }
    rxTcp(iface, pkt, frame) {
      const s = pkt.payload, f = s.flags, key = this.ck(s.dport, pkt.src, s.sport);
      let c = this.conns.get(key);
      if (!c) {
        if (f.rst) return;
        const svc = this.services.get(s.dport);
        const tmp = { lip: pkt.dst, lport: s.dport, rip: pkt.src, rport: s.sport };
        if (svc && f.syn && !f.ack) {
          if (this.synCookies) {
            tmp.snd = this.cookie(pkt.src, s.sport, s.dport); tmp.rcv = s.seq + 1;
            return this.tcpSend(tmp, { syn: true, ack: true }, '', `TCP SYN+ACK → ${pkt.src}:${s.sport}  (SYN 쿠키, 상태 저장 안 함)`,
              `SYN 쿠키가 켜져 있습니다. 서버는 연결 정보를 백로그 큐에 저장하지 않고, 대신 출발지/포트를 해시한 값(${tmp.snd})을 자신의 ISN으로 써서 SYN+ACK를 보냅니다. 정상 클라이언트만 이 값+1을 ACK로 돌려주므로, 그때 비로소 연결을 만듭니다. → SYN Flood로 메모리가 고갈되지 않습니다.`);
          }
          const half = [...this.conns.values()].filter((x) => x.state === 'SYN_RCVD').length;
          if (half >= this.backlog) {
            return this.ev('TCP', 'drop', `⚠ SYN 백로그 가득 (${half}/${this.backlog}) → 새 연결 요청 폐기`,
              `절반만 열린(half-open) 연결이 백로그 큐를 가득 채웠습니다. 서버는 SYN+ACK를 보내고 마지막 ACK를 기다리는 동안 연결 정보를 메모리에 보관하는데, 공격자가 가짜 출발지로 SYN만 대량 전송하면 큐가 꽉 차서 정상 사용자의 SYN도 버려집니다. 이것이 SYN Flood(서비스 거부) 공격입니다. 방어: SYN 쿠키, 방화벽의 SYN 속도 제한.`, frame);
          }
          c = Object.assign(tmp, { state: 'SYN_RCVD', snd: this.isn(), rcv: s.seq + 1, svc });
          this.conns.set(key, c);
          this.tcpSend(c, { syn: true, ack: true }, '', `TCP SYN+ACK → ${pkt.src}:${s.sport}  (3-way handshake ②)`,
            `포트 ${s.dport}에서 서비스가 대기(LISTEN) 중이므로 연결을 수락합니다. 상대의 SYN을 확인하는 ACK(=${c.rcv}, 상대 ISN+1)와 내 SYN(ISN=${c.snd - 1})을 한 세그먼트에 담습니다. 이 순간부터 서버는 half-open 상태를 메모리에 유지합니다.`);
          c.timer = this.sim.schedule(30000, () => { if (c.state === 'SYN_RCVD' && this.conns.get(key) === c) { this.conns.delete(key); this.ev('TCP', 'info', `half-open 연결 만료 (${c.rip}:${c.rport})`, '마지막 ACK가 30초 동안 오지 않아 연결 정보를 정리했습니다.'); } });
          return;
        }
        if (svc && this.synCookies && f.ack && !f.syn && s.ack === this.cookie(pkt.src, s.sport, s.dport) + 1) {
          c = Object.assign(tmp, { state: 'ESTABLISHED', snd: s.ack, rcv: s.seq, svc });
          this.conns.set(key, c);
          this.ev('TCP', 'rx', `SYN 쿠키 검증 성공 → 연결 수립 (${pkt.src}:${s.sport})`, 'ACK 번호가 쿠키+1과 일치합니다. 실제로 SYN+ACK를 받은 정상 클라이언트이므로 이제서야 연결 상태를 만듭니다.', frame);
        } else {
          this.ev('TCP', 'rx', `닫힌 포트 ${s.dport} → RST로 거절`, `포트 ${s.dport}에서 듣고 있는 서비스가 없습니다. TCP는 이런 경우 RST 플래그로 즉시 거절합니다. 포트 스캐너는 "SYN+ACK가 오면 열림, RST가 오면 닫힘, 아무 응답이 없으면 방화벽이 필터링"으로 포트 상태를 판별합니다.`, frame);
          tmp.snd = f.ack ? s.ack : 0; tmp.rcv = s.seq + (f.syn ? 1 : 0) + (s.data ? s.data.length : 0);
          return this.tcpSend(tmp, { rst: true, ack: true }, '', `TCP RST → ${pkt.src}:${s.sport}`);
        }
      }
      const end = (how) => { this.conns.delete(key); if (c.timer) c.timer.cancelled = true; if (c.h && c.h.closed) c.h.closed(how); };
      if (f.rst) {
        const was = c.state; this.conns.delete(key); if (c.timer) c.timer.cancelled = true;
        if (was === 'SYN_SENT') { if (c.h && c.h.fail) c.h.fail('refused'); } else if (c.h && c.h.closed) c.h.closed('reset');
        return;
      }
      if (c.state === 'SYN_SENT') {
        if (f.syn && f.ack && s.ack === c.snd) {
          c.rcv = s.seq + 1; c.state = 'ESTABLISHED'; if (c.timer) c.timer.cancelled = true;
          this.tcpSend(c, { ack: true }, '', `TCP ACK → ${c.rip}:${c.rport}  (3-way handshake ③, 연결 수립)`,
            `서버의 SYN+ACK를 받았습니다. 서버 ISN+1(=${c.rcv})을 ACK 번호로 보내 확인합니다. 이로써 양쪽이 서로의 순서번호를 알게 되어 연결이 수립(ESTABLISHED)됩니다.`);
          if (c.h.open) c.h.open(c);
        }
        return;
      }
      if (c.state === 'SYN_RCVD') {
        if (!(f.ack && s.ack === c.snd)) return;
        c.state = 'ESTABLISHED'; if (c.timer) c.timer.cancelled = true;
        this.ev('TCP', 'rx', `마지막 ACK 수신 → 연결 수립 (${c.rip}:${c.rport})`, '3-way handshake가 끝났습니다. 이제 양방향으로 데이터를 주고받을 수 있습니다.', frame);
      }
      if (c.state === 'ESTABLISHED') {
        if (s.data) {
          c.rcv = s.seq + s.data.length;
          if (c.svc) {
            const resp = c.svc.onData(c, s.data);
            this.ev('TCP', 'rx', `데이터 수신: "${s.data}"`, `seq ${s.seq}부터 ${s.data.length}바이트를 받았습니다. 다음에 받을 번호는 ${c.rcv}이며, 이 값을 ACK 번호로 알려줍니다.`, frame);
            this.tcpSend(c, { ack: true, psh: true }, resp, `TCP 데이터(응답) → ${c.rip}:${c.rport}`, `요청에 대한 응답 데이터를 보냅니다. ACK(=${c.rcv})를 함께 실어 받은 데이터도 확인해 줍니다(piggyback).`);
          } else {
            this.tcpSend(c, { ack: true }, '', `TCP ACK → ${c.rip}:${c.rport}  (데이터 수신 확인)`, `받은 데이터 ${s.data.length}바이트를 확인합니다. ACK 번호 ${c.rcv} = "여기까지 잘 받았고, 다음엔 ${c.rcv}번부터 보내라"는 뜻입니다. 이 확인이 없으면 송신 측이 재전송합니다(신뢰성).`);
            if (c.h && c.h.data) c.h.data(c, s.data);
          }
        }
        if (f.fin && c.state === 'ESTABLISHED') {
          c.rcv = s.seq + (s.data ? s.data.length : 0) + 1;
          this.tcpSend(c, { ack: true }, '', `TCP ACK → ${c.rip}:${c.rport}  (연결 종료 ②)`, '상대의 FIN을 확인했습니다.');
          c.state = 'LAST_ACK';
          this.tcpSend(c, { fin: true, ack: true }, '', `TCP FIN → ${c.rip}:${c.rport}  (연결 종료 ③)`, '나도 보낼 데이터가 없으므로 FIN을 보냅니다.');
        }
        return;
      }
      if (c.state === 'FIN_WAIT' && f.fin) {
        c.rcv = s.seq + 1;
        this.tcpSend(c, { ack: true }, '', `TCP ACK → ${c.rip}:${c.rport}  (연결 종료 ④, 완전히 닫힘)`, '상대의 FIN까지 확인했습니다. 4-way handshake가 끝나 연결이 완전히 종료됩니다.');
        return end('normal');
      }
      if (c.state === 'LAST_ACK' && f.ack && s.ack === c.snd) end('normal');
    }

    rxIcmp(iface, pkt, frame) {
      const m = pkt.payload, o = m.orig;
      if (o && o.proto === 'TCP') { // 내 TCP 연결 시도에 대한 ICMP 오류
        const key = this.ck(o.sport, o.dst, o.dport), c = this.conns.get(key);
        if (c && c.state === 'SYN_SENT') {
          this.conns.delete(key); if (c.timer) c.timer.cancelled = true;
          this.ev('ICMP', 'rx', `ICMP 오류 수신: ${NL.icmpName(m)} (from ${pkt.src})`, `중간 장비 ${pkt.src}가 내 TCP SYN을 전달하지 않고 버렸다고 알려왔습니다.`, frame);
          if (c.h.fail) c.h.fail(`${pkt.src}의 보고 — ${NL.icmpName(m)}`);
        }
        return;
      }
      super.rxIcmp(iface, pkt, frame);
    }
    failMsg(why, ip, port) {
      return why === 'refused' ? `연결 거부됨: ${ip}:${port} 포트가 닫혀 있습니다 (RST 수신).`
        : why === 'timeout' ? `연결 시간 초과: ${ip}:${port} — 응답이 없습니다 (방화벽 차단, 서버 과부하, 경로 문제 가능).\n`
        : why === 'noroute' ? '연결 실패: 목적지로 가는 경로가 없습니다.\n' : `연결 실패: ${why}\n`;
    }

    /* ----- 응용: HTTP / telnet / DNS ----- */
    resolve(name, cb) {
      if (NL.isIp(name)) return cb(name);
      if (!this.dns) { this.print(`이름 "${name}"을 해석할 수 없습니다: DNS 서버가 설정되지 않았습니다. (dns <서버IP>)`); return cb(null); }
      const sport = this.eph++, id = Math.floor(Math.random() * 60000);
      const timer = this.sim.schedule(3000, () => { this.udp.delete(sport); this.print(`DNS 요청 시간 초과 (서버 ${this.dns})`); cb(null); });
      this.udp.set(sport, (pkt, iface, frame) => {
        const d = pkt.payload.data; if (!d || d.app !== 'DNS' || d.id !== id) return;
        this.udp.delete(sport); timer.cancelled = true;
        this.ev('DNS', 'rx', `DNS 응답 수신: ${name} → ${d.answer || '존재하지 않는 이름'}`, '이름을 IP로 바꿨으니 이제 그 IP로 실제 통신을 시작합니다.', frame);
        if (!d.answer) this.print(`DNS: "${name}"을 찾을 수 없습니다 (NXDOMAIN)`);
        cb(d.answer);
      });
      const ok = this.originate({ dst: this.dns, proto: 'UDP', payload: { sport, dport: 53, data: { app: 'DNS', qr: 'query', id, name } } },
        { title: `DNS 질의 → ${this.dns}: "${name}의 IP는?"`, why: '사람은 이름을 쓰지만 IP 패킷에는 IP 주소가 필요합니다. DNS 서버(UDP 53번)에게 A 레코드를 물어봅니다.' });
      if (!ok) { this.udp.delete(sport); timer.cancelled = true; this.print('DNS 서버로 가는 경로가 없습니다.'); cb(null); }
    }
    dnsServe(pkt) {
      const d = pkt.payload.data; if (!d || d.app !== 'DNS' || d.qr !== 'query') return;
      const ans = this.dnsRecords[d.name.toLowerCase()] || null;
      this.originate({ src: pkt.dst, dst: pkt.src, proto: 'UDP', payload: { sport: 53, dport: pkt.payload.sport, data: { app: 'DNS', qr: 'response', id: d.id, name: d.name, answer: ans } } },
        { title: `DNS 응답 → ${pkt.src}: ${d.name} = ${ans || '없음'}`, why: '레코드 테이블에서 이름을 찾아 응답합니다.' });
    }
    http(target, port) {
      this.resolve(target, (ip) => {
        if (!ip) return;
        this.print(`${ip}:${port} 에 TCP 연결 중...`);
        this.connect(ip, port, {
          open: (c) => { this.print('연결됨 (3-way handshake 완료). HTTP 요청 전송: GET /');
            this.tcpSend(c, { ack: true, psh: true }, `GET / HTTP/1.1 Host: ${target}`, `HTTP 요청(GET /) → ${ip}:${port}`, `연결이 수립됐으니 응용 계층 데이터(HTTP 요청)를 TCP 세그먼트에 실어 보냅니다. PSH 플래그는 "버퍼에 쌓지 말고 바로 응용 프로그램에 올려라"는 뜻입니다.`); },
          data: (c, d) => { this.print('응답 수신: ' + d); this.tcpClose(c); },
          fail: (why) => this.print(this.failMsg(why, ip, port)),
          closed: (how) => this.print(how === 'normal' ? '연결 종료 (4-way handshake 완료).\n' : '연결이 리셋되었습니다.\n'),
        });
      });
    }
    telnet(ip, port) {
      this.print(`${ip}:${port} 연결 시도...`);
      this.connect(ip, port, {
        open: (c) => { this.print(`포트 ${port} 열림 — 연결 성공. 바로 종료합니다.`); this.tcpClose(c); },
        fail: (why) => this.print(why === 'refused' ? `포트 ${port} 닫힘 — 연결 거부 (RST).\n` : why === 'timeout' ? `응답 없음 — 시간 초과 (방화벽 필터링 의심).\n` : this.failMsg(why, ip, port)),
        closed: () => this.print('연결 종료.\n'),
      });
    }

    /* ----- DHCP 클라이언트 (DORA) ----- */
    dhcpStart() {
      const i = this.if0;
      i.ip = null; i.mask = null; this.routes = []; this.arp.clear();
      const d = (this.dhcp = { xid: Math.floor(Math.random() * 0xffffff), state: 'SELECTING', on: true });
      this.print('DHCP로 주소를 요청합니다 (Discover → Offer → Request → Ack)...');
      this.dhcpSend({ op: 'DISCOVER' }, 'DHCP Discover 브로드캐스트: "DHCP 서버 있나요?"',
        '아직 IP가 없으므로 출발지 IP는 0.0.0.0, 목적지는 255.255.255.255(브로드캐스트)입니다. UDP 68(클라이언트) → 67(서버). 라우터는 브로드캐스트를 넘기지 않으므로 DHCP 서버는 같은 LAN에 있어야 합니다(또는 릴레이 필요).');
      this.sim.schedule(4000, () => { if (this.dhcp === d && d.state !== 'BOUND') { d.state = 'FAILED'; this.print('DHCP 실패: 서버가 응답하지 않습니다. (서버 풀 고갈/차단 여부를 확인하세요)\n'); } });
    }
    dhcpSend(data, title, why) {
      const i = this.if0;
      Object.assign(data, { app: 'DHCP', xid: this.dhcp.xid, chaddr: i.mac });
      const f = this.mk(i, NL.BC, 'IPv4', { src: '0.0.0.0', dst: '255.255.255.255', ttl: 64, proto: 'UDP', payload: { sport: 68, dport: 67, data } });
      this.ev('DHCP', 'tx', title, why, f);
      this.sim.transmit(i.port, f);
    }
    dhcpClientRx(pkt) {
      const d = pkt.payload.data, st = this.dhcp, i = this.if0;
      if (!d || d.app !== 'DHCP' || !st || d.chaddr !== i.mac || d.xid !== st.xid) return;
      if (d.op === 'OFFER' && st.state === 'SELECTING') {
        st.state = 'REQUESTING';
        this.ev('DHCP', 'rx', `DHCP Offer 수신: ${d.yiaddr} (서버 ${d.server})`, '가장 먼저 도착한 Offer를 선택합니다. ※ 클라이언트는 Offer가 진짜 서버에서 온 것인지 검증하지 않습니다 → 가짜(Rogue) DHCP 서버 공격이 가능한 이유입니다.', this.pf(pkt));
        this.dhcpSend({ op: 'REQUEST', requested: d.yiaddr, server: d.server }, `DHCP Request 브로드캐스트: "${d.yiaddr}를 쓰겠습니다" (서버 ${d.server} 선택)`,
          'Request도 브로드캐스트로 보냅니다. 여러 DHCP 서버가 Offer를 보냈을 수 있으므로, 선택받지 못한 서버가 예약해 둔 주소를 회수하도록 알리기 위해서입니다.');
      } else if (d.op === 'ACK' && st.state === 'REQUESTING') {
        st.state = 'BOUND';
        i.ip = d.yiaddr; i.mask = d.mask; this.routes = d.gw ? [{ net: '0.0.0.0', mask: '0.0.0.0', gw: d.gw }] : []; if (d.dns) this.dns = d.dns;
        this.ev('DHCP', 'rx', `DHCP Ack 수신 → IP ${d.yiaddr} 설정 완료`, `서버가 임대를 확정했습니다. IP=${d.yiaddr}, 마스크=${d.mask}, 게이트웨이=${d.gw || '-'}, DNS=${d.dns || '-'}`, this.pf(pkt));
        this.print(`DHCP 완료: IP ${d.yiaddr} / ${d.mask}, 게이트웨이 ${d.gw || '-'}, DNS ${d.dns || '-'} (서버 ${d.server})\n`);
      }
    }

    /* ----- CLI ----- */
    exec(line) {
      line = line.trim(); if (!line) return;
      const tk = line.split(/\s+/), c = tk[0].toLowerCase(), a = tk.slice(1);
      const need = (ok, msg) => { if (!ok) NL.err(msg); };
      try {
        if (this.execExtra && this.execExtra(c, a)) return;
        switch (c) {
          case '?': case 'help': return this.print(this.helpText());
          case 'ipconfig': case 'ifconfig': case 'ip':
            if (a[0] && (a[0].toLowerCase() === '/renew' || a[0] === 'dhcp')) return this.dhcpStart();
            if (a[0] && a[0][0] !== '/' ) {
              need(NL.isIp(a[0]) && NL.isMask(a[1] || ''), '사용법: ip <IP> <서브넷마스크> [게이트웨이]   예) ip 192.168.1.10 255.255.255.0 192.168.1.1');
              need(!a[2] || NL.isIp(a[2]), '게이트웨이 주소가 올바르지 않습니다.');
              this.dhcp = null; this.setIp(a[0], a[1], a[2] || this.gw);
              return this.print(`IP 설정 완료: ${a[0]} / ${a[1]}` + (this.gw ? `, 게이트웨이 ${this.gw}` : ''));
            }
            return this.print(this.info());
          case 'dhcp': return this.dhcpStart();
          case 'gateway': need(NL.isIp(a[0] || ''), '사용법: gateway <IP>'); this.routes = [{ net: '0.0.0.0', mask: '0.0.0.0', gw: a[0] }]; return this.print('기본 게이트웨이: ' + a[0]);
          case 'dns':
            if (a[0] === 'add') { need(a[1] && NL.isIp(a[2] || ''), '사용법: dns add <이름> <IP>'); this.dnsRecords[a[1].toLowerCase()] = a[2]; return this.print(`DNS 레코드 추가: ${a[1]} → ${a[2]}`); }
            need(NL.isIp(a[0] || ''), '사용법: dns <DNS서버IP>  |  dns add <이름> <IP> (서버에서)'); this.dns = a[0]; return this.print('DNS 서버: ' + a[0]);
          case 'ping': {
            let count = 4, t = a[0];
            if (a[0] === '-n' || a[0] === '-c') { count = Math.min(20, +a[1] || 4); t = a[2]; }
            need(t, '사용법: ping [-n 횟수] <IP 또는 이름>');
            return this.resolve(t, (ip) => ip && this.ping(ip, { count }));
          }
          case 'tracert': case 'traceroute': need(a[0], '사용법: tracert <IP 또는 이름>'); return this.resolve(a[0], (ip) => ip && this.trace(ip));
          case 'arp':
            if (a[0] === '-d') { if (a[1]) this.arp.delete(a[1]); else this.arp.clear(); return this.print('ARP 캐시를 삭제했습니다.'); }
            if (a[0] === '-s') { need(NL.isIp(a[1] || '') && /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i.test(a[2] || ''), '사용법: arp -s <IP> <MAC>'); this.arp.set(a[1], { mac: a[2].toLowerCase(), static: true }); return this.print(`정적 ARP 항목 추가: ${a[1]} → ${a[2]}`); }
            return this.print('ARP 캐시 (IP ↔ MAC 대응표):\n' + this.arpText());
          case 'nslookup': need(a[0], '사용법: nslookup <이름>'); return this.resolve(a[0], (ip) => ip && this.print(`이름: ${a[0]}\n주소: ${ip}\n`));
          case 'http': case 'curl': need(a[0], '사용법: http <IP 또는 이름> [포트]'); return this.http(a[0].replace(/^https?:\/\//, ''), +a[1] || 80);
          case 'telnet': need(a[0] && +a[1], '사용법: telnet <IP> <포트>   (TCP 포트 열림 여부 확인)'); return this.resolve(a[0], (ip) => ip && this.telnet(ip, +a[1]));
          case 'netstat': {
            const L = ['  프로토콜  로컬 포트   원격 주소               상태'];
            this.services.forEach((s, p) => L.push(`  TCP       ${NL.pad(p, 11)}${NL.pad('*', 24)}LISTEN (${s.name})`));
            this.conns.forEach((x) => L.push(`  TCP       ${NL.pad(x.lport, 11)}${NL.pad(x.rip + ':' + x.rport, 24)}${x.state}${x.state === 'SYN_RCVD' ? '  ← half-open' : ''}`));
            const half = [...this.conns.values()].filter((x) => x.state === 'SYN_RCVD').length;
            L.push(`  half-open(SYN_RCVD) 연결: ${half} / 백로그 ${this.backlog}   SYN 쿠키: ${this.synCookies ? '켜짐' : '꺼짐'}`);
            return this.print(L.join('\n'));
          }
          case 'service':
            if (a[0] === 'add' && +a[1]) { this.addService(+a[1]); return this.print(`TCP ${a[1]} 포트에서 서비스 시작 (LISTEN)`); }
            if (a[0] === 'remove' && +a[1]) { this.services.delete(+a[1]); return this.print(`TCP ${a[1]} 서비스 중지`); }
            return this.print('열린 포트: ' + ([...this.services.keys()].join(', ') || '없음') + '\n사용법: service add|remove <포트>');
          case 'syn-cookies': this.synCookies = a[0] === 'on'; return this.print('SYN 쿠키: ' + (this.synCookies ? '켜짐' : '꺼짐'));
          case 'route': return this.print('라우팅 테이블:\n' + (this.if0.ip ? `  ${NL.net(this.if0.ip, this.if0.mask)}/${NL.maskLen(this.if0.mask)}  직접 연결 (eth0)\n` : '') + (this.gw ? `  0.0.0.0/0  via ${this.gw}  (기본 게이트웨이)` : '  (기본 게이트웨이 없음)'));
          case 'hostname': need(a[0] && !this.sim.dev(a[0]), '사용법: hostname <새이름> (중복 불가)'); this.name = a[0]; return;
          default: this.print(`'${c}'은(는) 알 수 없는 명령입니다. help 를 입력해 보세요.`);
        }
      } catch (e) { if (e && e.cli) this.print(e.msg); else throw e; }
    }
    helpText() {
      return ['사용 가능한 명령:',
        '  ipconfig                         IP 설정 보기',
        '  ip <IP> <마스크> [게이트웨이]    고정 IP 설정   예) ip 192.168.1.10 255.255.255.0 192.168.1.1',
        '  ipconfig /renew  (또는 dhcp)     DHCP로 IP 자동 할당',
        '  gateway <IP> / dns <IP>          기본 게이트웨이 / DNS 서버 설정',
        '  ping [-n 횟수] <대상>            ICMP 연결 확인',
        '  tracert <대상>                   경로 추적 (TTL 이용)',
        '  arp -a | arp -d | arp -s IP MAC  ARP 캐시 보기 / 삭제 / 정적 등록',
        '  nslookup <이름>                  DNS 조회',
        '  http <대상> [포트]               웹 요청 (TCP 3-way handshake 관찰)',
        '  telnet <IP> <포트>               TCP 포트 열림 확인',
        '  netstat                          TCP 연결/대기 포트 보기',
        '  service add|remove <포트>        TCP 서비스 열기/닫기',
        '  dns add <이름> <IP>              (서버) DNS 레코드 등록',
        '  syn-cookies on|off               (서버) SYN Flood 방어',
        '  route / hostname <이름> / clear'].join('\n');
    }
    info() {
      const i = this.if0;
      return [`${this.name} (${NL.types[this.type].label})`, `  MAC 주소 ........ : ${i.mac}`, `  IPv4 주소 ....... : ${i.ip || '(없음)'}${this.dhcp && this.dhcp.state === 'BOUND' ? '  (DHCP)' : ''}`,
        `  서브넷 마스크 ... : ${i.mask || '(없음)'}`, `  기본 게이트웨이 . : ${this.gw || '(없음)'}`, `  DNS 서버 ........ : ${this.dns || '(없음)'}`,
        `  링크 상태 ....... : ${i.port.link ? '연결됨' : '케이블 없음'}`].join('\n');
    }
    panel() { return this.info() + '\n\nARP 캐시:\n' + this.arpText() + (this.services.size ? '\n\n열린 TCP 포트: ' + [...this.services.keys()].join(', ') : '') +
      (Object.keys(this.dnsRecords).length ? '\n\nDNS 레코드:\n' + Object.entries(this.dnsRecords).map(([n, ip]) => `  ${n} → ${ip}`).join('\n') : ''); }
    runningConfig() {
      const L = [], i = this.if0;
      if (i.ip && !(this.dhcp && this.dhcp.on)) L.push(`ip ${i.ip} ${i.mask}${this.gw ? ' ' + this.gw : ''}`);
      if (this.dns && !(this.dhcp && this.dhcp.on)) L.push('dns ' + this.dns);
      this.services.forEach((s, p) => L.push('service add ' + p));
      Object.entries(this.dnsRecords).forEach(([n, ip]) => L.push(`dns add ${n} ${ip}`));
      if (this.synCookies) L.push('syn-cookies on');
      this.arp.forEach((e, ip) => { if (e.static) L.push(`arp -s ${ip} ${e.mac}`); });
      return L;
    }
  }
  NL.Host = Host;
  NL.register('pc', Host, 'PC', 'PC');
  NL.register('server', Host, 'SRV', '서버');
})(typeof window !== 'undefined' ? window : globalThis);
