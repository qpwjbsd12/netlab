/* NetLab 공격자 PC — 시뮬레이터 내부의 가상 장비만을 대상으로 하는 교육용 공격 재현 */
(function (g) {
  'use strict';
  const NL = g.NL;
  const rnd = (a, b) => a + Math.floor(Math.random() * (b - a + 1));

  class Attacker extends NL.Host {
    constructor(sim, type, name, x, y) {
      super(sim, type, name, x, y);
      this.sniff = true; this.mitm = null; this.scan = null; this.rogue = false; this.rogueLeases = {};
    }
    /* 내 MAC이 아닌 프레임이 도착 = 스위치가 플러딩했다는 뜻 → 도청 */
    onForeign(iface, frame) {
      if (!this.sniff || frame._atk || frame.type !== 'IPv4') return;
      this.print(`🕵 [도청] ${NL.brief(frame)}   (목적지 MAC ${frame.dst} — 내 것이 아닌데도 수신됨)`);
      this.ev('ATTACK', 'info', `🕵 도청: ${NL.brief(frame)}`, '스위치가 이 프레임을 플러딩했기 때문에 공격자의 포트에도 도착했습니다. 일반 PC는 자기 MAC이 아닌 프레임을 버리지만, 공격자는 NIC를 무차별(promiscuous) 모드로 두고 전부 읽습니다.', frame);
    }
    postRoute(inIf, outIf, pkt) {
      if (this.sniff) {
        const d = pkt.payload.data;
        this.print(`🕵 [중간자] 가로챔: ${NL.brief({ type: 'IPv4', payload: pkt })}${typeof d === 'string' && d ? `  내용="${d}"` : ''}`);
        this.ev('ATTACK', 'info', `🕵 중간자(MITM): ${pkt.src} → ${pkt.dst} 패킷을 가로채 읽은 뒤 전달`, '피해자는 이 패킷을 게이트웨이에게 보낸다고 생각하지만, 실제 프레임의 목적지 MAC은 공격자입니다. 공격자는 내용을 읽고(또는 변조하고) 진짜 목적지로 전달하므로 피해자는 통신이 정상이라고 느낍니다. 암호화되지 않은 프로토콜(HTTP, Telnet 등)은 내용이 그대로 노출됩니다. → HTTPS/SSH가 필요한 이유.', this.pf(pkt, inIf));
      }
      return pkt;
    }
    raw(pkt, title, why) { pkt._atk = true; return this.originate(pkt, { title, why }); }

    execExtra(c, a) {
      const i = this.if0;
      const needIp = () => { if (!i.ip) NL.err('먼저 IP를 설정하세요. 예) ip 192.168.1.66 255.255.255.0 192.168.1.1'); };
      switch (c) {
        case 'attacks': this.print(this.attackHelp()); return true;
        case 'sniff': this.sniff = a[0] !== 'off'; this.print('도청(무차별 모드): ' + (this.sniff ? '켜짐' : '꺼짐')); return true;

        case 'arpspoof': {
          needIp();
          if (a[0] === 'stop') {
            const m = this.mitm; if (!m) { this.print('진행 중인 ARP 스푸핑이 없습니다.'); return true; }
            this.fakeArp(m.vmac, m.gw, m.gmac, m.victim, false); this.fakeArp(m.gmac, m.victim, m.vmac, m.gw, false);
            this.mitm = null; this.forwarding = false; this.print('ARP 스푸핑 중지: 올바른 ARP 정보를 다시 보내 피해자의 캐시를 복구했습니다.'); return true;
          }
          const [victim, gw] = a;
          if (!NL.isIp(victim || '') || !NL.isIp(gw || '')) NL.err('사용법: arpspoof <피해자IP> <게이트웨이IP>   |   arpspoof stop');
          this.print(`[ARP 스푸핑] ① 먼저 정상적인 ARP로 피해자(${victim})와 게이트웨이(${gw})의 진짜 MAC을 알아냅니다...`);
          this.arpQuery(victim, (vmac) => this.arpQuery(gw, (gmac) => {
            if (!vmac || !gmac) return this.print('실패: 대상의 MAC을 알아낼 수 없습니다. (대상이 없거나 스위치의 DAI가 내 ARP를 차단했을 수 있습니다)\n');
            this.mitm = { victim, gw, vmac, gmac }; this.forwarding = true;
            this.print(`  피해자 MAC=${vmac}, 게이트웨이 MAC=${gmac}`);
            this.print(`② 위조 ARP 응답 전송: 피해자에게 "게이트웨이(${gw})는 나(${i.mac})", 게이트웨이에게 "피해자(${victim})는 나"`);
            this.fakeArp(vmac, gw, i.mac, victim, true); this.fakeArp(gmac, victim, i.mac, gw, true);
            this.print('③ IP 포워딩을 켜서 가로챈 패킷을 원래 목적지로 전달합니다 → 피해자는 눈치채지 못합니다.');
            this.print('   피해자 PC에서 arp -a 로 게이트웨이의 MAC이 바뀌었는지 확인해 보세요.');
            this.print('   [방어] 스위치: DHCP Snooping + DAI(ip arp inspection) / 호스트: 정적 ARP(arp -s) / 암호화(HTTPS)\n');
          }));
          return true;
        }
        case 'macflood': {
          const n = Math.min(+a[0] || 40, 80);
          this.print(`[MAC 플러딩] 출발지 MAC을 매번 바꾼 프레임 ${n}개를 전송합니다 → 스위치의 MAC 테이블(CAM)을 가짜 항목으로 가득 채웁니다.`);
          for (let k = 0; k < n; k++) {
            const f = { src: NL.randMac(), dst: NL.randMac(), type: 'IPv4', vlan: null, _atk: true,
              payload: { src: `10.${rnd(0, 255)}.${rnd(0, 255)}.${rnd(1, 254)}`, dst: `10.${rnd(0, 255)}.${rnd(0, 255)}.${rnd(1, 254)}`, ttl: 64, proto: 'UDP', payload: { sport: rnd(1024, 65000), dport: rnd(1, 1024), data: 'flood' } } };
            if (k === 0) this.ev('ATTACK', 'tx', `☠ MAC 플러딩 시작 (${n}개 프레임, 출발지 MAC 무작위)`, '스위치는 들어오는 프레임의 출발지 MAC을 무조건 학습합니다. 테이블 용량은 유한하므로 가짜 MAC으로 가득 채우면, 정상 PC의 MAC을 학습하지 못해 그 PC로 가는 프레임이 모든 포트로 플러딩됩니다 → 도청 가능.', f);
            this.sim.transmit(i.port, f);
          }
          this.print('   스위치에서 show mac address-table 을 확인하고, 다른 PC끼리 ping을 해 보세요. 이 터미널에 [도청]이 뜨면 성공입니다.');
          this.print('   [방어] 스위치 포트에 switchport port-security (MAC 개수 제한)\n');
          return true;
        }
        case 'synflood': {
          needIp();
          const ip = a[0], port = +a[1], n = Math.min(+a[2] || 20, 60);
          if (!NL.isIp(ip || '') || !port) NL.err('사용법: synflood <대상IP> <포트> [개수]');
          this.print(`[SYN Flood] ${ip}:${port} 로 출발지 IP를 위조한 SYN ${n}개를 전송합니다. 서버는 SYN+ACK를 보내고 오지 않을 ACK를 기다리며 백로그를 소모합니다.`);
          for (let k = 0; k < n; k++)
            this.raw({ src: `${rnd(11, 190)}.${rnd(0, 255)}.${rnd(0, 255)}.${rnd(1, 254)}`, dst: ip, proto: 'TCP',
              payload: { sport: rnd(1024, 65000), dport: port, seq: rnd(1000, 9e6), ack: 0, flags: { syn: true, ack: false, fin: false, rst: false, psh: false }, data: '' } },
              `☠ 위조 SYN → ${ip}:${port}`, '출발지 IP가 가짜이므로 서버의 SYN+ACK는 엉뚱한 곳으로 가고, 3-way handshake는 영원히 완료되지 않습니다. 서버에는 half-open 연결만 쌓입니다.');
          this.print('   서버에서 netstat 으로 half-open 연결을 확인하고, 다른 PC에서 http 접속을 시도해 보세요 (30초간 지속).');
          this.print('   [방어] 서버: syn-cookies on / 방화벽: firewall syn-limit <n>\n');
          return true;
        }
        case 'pingflood': {
          needIp();
          const ip = a[0], n = Math.min(+a[1] || 20, 60);
          if (!NL.isIp(ip || '')) NL.err('사용법: pingflood <대상IP> [개수]');
          this.print(`[Ping Flood] ${ip} 로 ICMP Echo Request ${n}개를 연속 전송합니다.`);
          for (let k = 0; k < n; k++) this.raw({ dst: ip, proto: 'ICMP', payload: { type: 8, code: 0, id: 60000, seq: k + 1, data: 'X'.repeat(32) } }, `☠ Ping Flood → ${ip} (#${k + 1})`, '대량의 ICMP로 대상의 대역폭/CPU를 소모시키는 가장 단순한 DoS입니다.');
          this.print('   [방어] 방화벽: firewall icmp-limit <n> / 라우터 ACL로 ICMP 제한\n');
          return true;
        }
        case 'portscan': {
          needIp();
          const ip = a[0];
          if (!NL.isIp(ip || '')) NL.err('사용법: portscan <대상IP>');
          const ports = [21, 22, 23, 25, 53, 80, 443, 3389];
          const sc = (this.scan = { ip, res: {}, base: rnd(30000, 40000) });
          this.print(`[포트 스캔] ${ip} 의 TCP 포트 ${ports.join(', ')} 에 SYN만 보내 반응을 봅니다 (SYN 스캔 / half-open 스캔).`);
          ports.forEach((p, k) => { sc.res[p] = 'filtered';
            this.raw({ dst: ip, proto: 'TCP', payload: { sport: sc.base + k, dport: p, seq: rnd(1000, 9e6), ack: 0, flags: { syn: true, ack: false, fin: false, rst: false, psh: false }, data: '' } },
              `☠ 포트 스캔 SYN → ${ip}:${p}`, 'SYN+ACK가 오면 열림(open), RST가 오면 닫힘(closed), 아무 응답도 없으면 방화벽이 버린 것(filtered)으로 판단합니다.'); });
          this.sim.schedule(3500, () => {
            if (this.scan !== sc) return; this.scan = null;
            this.print(`  ${ip} 스캔 결과:\n  PORT     STATE`);
            ports.forEach((p) => this.print(`  ${NL.pad(p + '/tcp', 9)}${sc.res[p] === 'open' ? 'open      ← 서비스 동작 중' : sc.res[p] === 'closed' ? 'closed' : 'filtered  ← 응답 없음(방화벽)'}`));
            this.print('   [방어] 방화벽의 기본 차단(default deny) — 필요한 포트만 허용하면 나머지는 filtered로 보여 정보를 주지 않습니다.\n');
          });
          return true;
        }
        case 'dhcpstarve': {
          const n = Math.min(+a[0] || 20, 60);
          this.print(`[DHCP 고갈] 가짜 MAC ${n}개로 DHCP Discover를 보내 서버의 주소 풀을 모두 소진시킵니다.`);
          for (let k = 0; k < n; k++) {
            const mac = NL.randMac();
            const f = { src: mac, dst: NL.BC, type: 'IPv4', vlan: null, _atk: true,
              payload: { src: '0.0.0.0', dst: '255.255.255.255', ttl: 64, proto: 'UDP', payload: { sport: 68, dport: 67, data: { app: 'DHCP', op: 'DISCOVER', xid: rnd(1, 0xffffff), chaddr: mac } } } };
            if (k === 0) this.ev('ATTACK', 'tx', `☠ DHCP 고갈 공격 시작 (가짜 클라이언트 ${n}개)`, 'DHCP 서버는 Discover를 보낸 MAC마다 주소를 하나씩 예약합니다. 요청자가 진짜인지 확인하지 않으므로, 가짜 MAC으로 풀을 비워 정상 사용자가 IP를 못 받게 만들 수 있습니다. 보통 그 다음 단계로 가짜 DHCP 서버를 띄웁니다.', f);
            this.sim.transmit(i.port, f);
          }
          this.print('   DHCP 서버(라우터)에서 show ip dhcp binding 을 확인해 보세요.');
          this.print('   [방어] 스위치: Port Security + ip dhcp snooping limit rate\n');
          return true;
        }
        case 'dhcprogue': {
          needIp();
          this.rogue = a[0] !== 'off';
          if (this.rogue) { this.udp.set(67, (pkt) => this.rogueServe(pkt)); this.forwarding = true; } else this.udp.delete(67);
          this.print(this.rogue ? `[가짜 DHCP 서버] 켜짐: 클라이언트에게 게이트웨이=${i.ip}(나), DNS=${i.ip}(나)를 나눠줍니다 → 피해자의 모든 외부 트래픽이 나를 거쳐 갑니다.\n   [방어] 스위치: ip dhcp snooping (서버 방향 포트만 trust)\n` : '가짜 DHCP 서버: 꺼짐');
          return true;
        }
      }
      return false;
    }
    fakeArp(dstMac, spoofIp, sha, tpa, atk) {
      const i = this.if0;
      const f = this.mk(i, dstMac, 'ARP', { op: 'reply', sha, spa: spoofIp, tha: dstMac, tpa }, atk ? { _atk: true } : null);
      this.ev(atk ? 'ATTACK' : 'ARP', 'tx', atk ? `☠ 위조 ARP 응답: "${spoofIp}는 ${sha}(공격자)에 있다" → ${tpa}` : `ARP 복구: "${spoofIp}는 ${sha}" → ${tpa}`,
        atk ? `아무도 요청하지 않은 ARP 응답(Gratuitous/Unsolicited)을 보냅니다. ARP에는 인증이 없어서 수신자는 이 거짓 정보를 그대로 믿고 ARP 캐시를 덮어씁니다. 이후 ${tpa}가 ${spoofIp}에게 보내는 모든 프레임은 공격자의 MAC으로 전달됩니다.` : '공격을 끝내며 올바른 정보로 되돌립니다.', f);
      this.sim.transmit(i.port, f);
    }
    rogueServe(pkt) {
      const d = pkt.payload.data, i = this.if0;
      if (!d || d.app !== 'DHCP' || !i.ip || d.chaddr === i.mac) return;
      const send = (op, ip) => {
        const data = { app: 'DHCP', op, xid: d.xid, chaddr: d.chaddr, yiaddr: ip, mask: i.mask, gw: i.ip, dns: i.ip, server: i.ip };
        const f = this.mk(i, d.chaddr, 'IPv4', { src: i.ip, dst: '255.255.255.255', ttl: 64, proto: 'UDP', payload: { sport: 67, dport: 68, data } }, { _atk: true });
        this.ev('ATTACK', 'tx', `☠ 가짜 DHCP ${op} → ${d.chaddr}: IP ${ip}, 게이트웨이=${i.ip}(공격자)`, '진짜 서버보다 먼저(또는 진짜 서버의 풀이 고갈된 뒤) 응답하면 클라이언트는 이 설정을 받아들입니다. 게이트웨이와 DNS가 공격자로 지정되므로 중간자 공격·피싱 사이트 유도가 가능해집니다.', f);
        this.sim.transmit(i.port, f);
      };
      if (d.op === 'DISCOVER') {
        let ip = this.rogueLeases[d.chaddr];
        if (!ip) { const used = Object.values(this.rogueLeases); for (let n = NL.ip2int(NL.bcast(i.ip, i.mask)) - 1; n > NL.ip2int(NL.net(i.ip, i.mask)); n--) { const c = NL.int2ip(n); if (c !== i.ip && c !== this.gw && !used.includes(c)) { ip = c; break; } } }
        if (!ip) return;
        this.rogueLeases[d.chaddr] = ip; send('OFFER', ip);
      } else if (d.op === 'REQUEST' && d.server === i.ip && this.rogueLeases[d.chaddr]) {
        send('ACK', this.rogueLeases[d.chaddr]);
        this.print(`☠ 피해자 ${d.chaddr} 가 가짜 DHCP 설정을 받았습니다 (IP ${this.rogueLeases[d.chaddr]}, 게이트웨이=나).`);
      }
    }
    rxTcp(iface, pkt, frame) {
      const s = pkt.payload, sc = this.scan;
      if (sc && pkt.src === sc.ip && s.dport >= sc.base && s.dport < sc.base + 8) {
        if (s.flags.syn && s.flags.ack) {
          sc.res[s.sport] = 'open';
          this.raw({ dst: pkt.src, proto: 'TCP', payload: { sport: s.dport, dport: s.sport, seq: s.ack, ack: 0, flags: { syn: false, ack: false, fin: false, rst: true, psh: false }, data: '' } }, `포트 ${s.sport} 열림 확인 → RST로 즉시 끊음`, '연결을 끝까지 맺지 않고 RST로 끊으면 서버 응용 프로그램 로그에 남지 않는 경우가 많아 "스텔스 스캔"이라고도 부릅니다.');
        } else if (s.flags.rst) sc.res[s.sport] = 'closed';
        return;
      }
      super.rxTcp(iface, pkt, frame);
    }
    attackHelp() {
      return ['공격 명령 (이 시뮬레이터 안의 가상 장비에만 작동하는 학습용 재현입니다):',
        '  arpspoof <피해자IP> <게이트웨이IP>   ARP 스푸핑으로 중간자(MITM) 되기   | arpspoof stop',
        '  macflood [개수]                      MAC 테이블 넘치게 하기 → 스위치를 허브처럼',
        '  dhcpstarve [개수]                    DHCP 주소 풀 고갈',
        '  dhcprogue on|off                     가짜 DHCP 서버',
        '  portscan <IP>                        TCP SYN 포트 스캔',
        '  synflood <IP> <포트> [개수]          SYN Flood (서비스 거부)',
        '  pingflood <IP> [개수]                ICMP Flood',
        '  sniff on|off                         도청 출력 켜기/끄기',
        '각 공격을 실행하면 원리와 방어 방법이 함께 출력됩니다.'].join('\n');
    }
    helpText() { return super.helpText() + '\n\n' + this.attackHelp(); }
  }
  NL.Attacker = Attacker;
  NL.register('attacker', Attacker, 'ATK', '공격자 PC');
})(typeof window !== 'undefined' ? window : globalThis);
