/* NetLab UI — 토폴로지 캔버스, 패킷 애니메이션, 터미널, 이벤트 해설 패널 */
(function () {
  'use strict';
  const NL = window.NL, sim = new NL.Sim();
  window.sim = sim;
  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[c]);
  const svg = $('topo');
  let sel = null, tool = 'select', cableFrom = null, playing = true, speed = 1, curLab = null, hintTimer = null;
  const hist = new Map();
  let histPos = 0;

  /* ---------- 아이콘 ---------- */
  const ICON = {
    pc: '<rect class="body" x="-22" y="-20" width="44" height="29" rx="3"/><path class="glyph" d="M-7 9v6M7 9v6M-14 16h28"/>',
    attacker: '<rect class="body" x="-22" y="-20" width="44" height="29" rx="3"/><path class="glyph" d="M-7 9v6M7 9v6M-14 16h28M-8 -11l5 5-5 5M1 -1h8"/>',
    server: '<rect class="body" x="-18" y="-22" width="36" height="44" rx="3"/><path class="glyph" d="M-18 -8h36M-18 6h36M-11 -15h6M-11 -1h6M-11 13h6"/>',
    switch: '<rect class="body" x="-28" y="-15" width="56" height="30" rx="5"/><path class="glyph" d="M-16 -5h28M6 -10l6 5-6 5M16 6h-28M-6 1l-6 5 6 5"/>',
    router: '<circle class="body" r="24"/><path class="glyph" d="M-14 0h28M0 -14v28M-14 0l5 -4M-14 0l5 4M14 0l-5 -4M14 0l-5 4M0 -14l-4 5M0 -14l4 5M0 14l-4 -5M0 14l4 -5"/>',
    firewall: '<rect class="body" x="-24" y="-20" width="48" height="40" rx="3"/><path class="glyph" d="M-24 -7h48M-24 6h48M-8 -20v13M10 -20v13M0 -7v13M-14 6v14M14 6v14"/>',
  };
  const portUp = (p) => p.link && !p.shutdown && !p.errDisabled;

  /* ---------- 그리기 ---------- */
  function draw() {
    let L = '';
    for (const l of sim.links) {
      const a = l.a.dev, b = l.b.dev, dx = b.x - a.x, dy = b.y - a.y, len = Math.hypot(dx, dy) || 1;
      const off = Math.min(52, len * 0.3), ux = dx / len, uy = dy / len;
      const lab = (p, d, s) => {
        const x = d.x + ux * off * s, y = d.y + uy * off * s;
        const i = d.ifaces && d.ifaces.find((q) => q.port === p && !q.sub);
        const txt = d instanceof NL.Host ? '' : p.name + (i && i.ip ? ' ' + i.ip : '');
        return `<circle class="dot ${portUp(l.a) && portUp(l.b) ? 'up' : 'down'}" cx="${x - ux * 14 * s}" cy="${y - uy * 14 * s}" r="3.5"/>` + (txt ? `<text class="plabel" x="${x - uy * 11}" y="${y + ux * 11 + 3}">${esc(txt)}</text>` : '');
      };
      L += `<line class="link${sel === l ? ' sel' : ''}" x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}"/>` +
        `<line class="linkhit" data-link="${l.id}" x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}"/>` + lab(l.a, a, 1) + lab(l.b, b, -1);
    }
    $('gLinks').innerHTML = L;
    let D = '';
    for (const d of sim.devices) {
      const sub = d instanceof NL.Host ? (d.if0.ip ? d.if0.ip + '/' + NL.maskLen(d.if0.mask) : 'IP 없음') : '';
      D += `<g class="dev ${d.type}${sel === d ? ' sel' : ''}${cableFrom && cableFrom.dev === d ? ' from' : ''}" data-dev="${esc(d.name)}" transform="translate(${d.x},${d.y})">` +
        `<circle class="halo" r="36"/>${ICON[d.type]}<text class="name" y="40">${esc(d.name)}</text>${sub ? `<text class="sub" y="53">${sub}</text>` : ''}</g>`;
    }
    $('gDevs').innerHTML = D;
  }
  function drawPackets() {
    let h = '';
    for (const t of sim.transits) {
      if (t.t0 > sim.time) continue;
      const k = Math.min(1, (sim.time - t.t0) / (t.t1 - t.t0)), a = t.from.dev, b = t.to.dev;
      const x = a.x + (b.x - a.x) * k, y = a.y + (b.y - a.y) * k, lab = NL.shortLabel(t.frame), w = Math.max(34, lab.length * 6.6 + 10);
      h += `<g class="pk k-${NL.kind(t.frame)}${t.frame._atk ? ' atk' : ''}" transform="translate(${x.toFixed(1)},${y.toFixed(1)})"><rect x="${-w / 2}" y="-9" width="${w}" height="18" rx="5"/><text y="3.5">${esc(lab)}</text></g>`;
    }
    $('gPk').innerHTML = h;
  }
  function hint(html, sticky) {
    $('hint').innerHTML = html; $('hint').style.display = html ? '' : 'none';
    clearTimeout(hintTimer);
    if (html && !sticky) hintTimer = setTimeout(defaultHint, 4500);
  }
  function defaultHint() {
    hint(tool === 'cable' ? (cableFrom ? `<b>${esc(cableFrom.dev.name)} ${cableFrom.name}</b> → 연결할 상대 장비를 클릭하세요 (Esc 취소)` : '🔌 케이블 모드: 연결할 <b>첫 번째 장비</b>를 클릭하세요')
      : sim.devices.length ? '' : '왼쪽에서 장비를 추가하고, 🔌 케이블로 연결한 뒤, 장비를 클릭해 터미널에서 설정해 보세요.', true);
  }

  /* ---------- 선택 / 터미널 ---------- */
  function select(x) {
    sel = x; draw(); renderTerm(); renderInfoForm(); renderInfo();
    if ($('evOnlySel').checked) renderEvents();
  }
  const selDev = () => (sel && sel.ports ? sel : null);
  function renderTerm() {
    const d = selDev(), out = $('termOut');
    $('termTitle').textContent = d ? `터미널 — ${d.name} (${NL.types[d.type].label})` : '터미널';
    $('prompt').textContent = d ? d.prompt() : '';
    $('cmd').placeholder = d ? '' : '장비를 클릭해 선택하세요';
    $('cmd').disabled = !d;
    out.textContent = d ? d.term.join('\n') : '';
    out.scrollTop = out.scrollHeight;
  }
  function runLine(d, line) {
    line = line.trim();
    d.print(d.prompt() + line);
    if (!line) return;
    if (/^(clear|cls)$/i.test(line)) { d.term = []; return; }
    sim.log({ dev: d.name, kind: 'CMD', dir: 'cmd', title: `${d.name}> ${line}`, why: '' });
    try { d.exec(line); } catch (e) { d.print('내부 오류: ' + e.message); console.error(e); }
  }
  $('cmd').addEventListener('keydown', (e) => {
    const d = selDev(); if (!d) return;
    const h = hist.get(d) || [];
    if (e.key === 'Enter') {
      const v = $('cmd').value; $('cmd').value = '';
      if (v.trim()) { h.push(v); hist.set(d, h); } histPos = h.length;
      runLine(d, v); draw(); renderTerm(); renderInfo();
    } else if (e.key === 'ArrowUp') { if (histPos > 0) $('cmd').value = h[--histPos]; e.preventDefault(); }
    else if (e.key === 'ArrowDown') { histPos = Math.min(h.length, histPos + 1); $('cmd').value = h[histPos] || ''; e.preventDefault(); }
  });
  $('termWrap').addEventListener('click', () => { if (!String(window.getSelection())) $('cmd').focus(); });
  sim.onTerm = (d) => { if (d === sel) renderTerm(); };

  /* ---------- 이벤트 패널 ---------- */
  let evCount = 0;
  function evVisible(ev) {
    if ($('evOnlySel').checked && selDev() && ev.dev !== sel.name) return false;
    if ($('evHideL2').checked && ev.kind === 'L2') return false;
    return true;
  }
  function evEl(ev) {
    const el = document.createElement('div');
    if (ev.kind === 'CMD') { el.className = 'ev k-CMD'; el.textContent = '▸ ' + ev.title; return el; }
    el.className = `ev k-${ev.kind} d-${ev.dir}`;
    el.innerHTML = `<div class="evh"><span class="t">${(ev.t / 1000).toFixed(3)}s</span><span class="dv">${esc(ev.dev)}</span><span class="chip k-${ev.kind}">${ev.kind}</span>` +
      `<span class="ttl">${esc(ev.title)}</span></div>${ev.why ? `<div class="why">${esc(ev.why)}</div>` : ''}${ev.frame ? '<div class="more">▾ 클릭: 패킷 해부 (계층별 헤더)</div>' : ''}`;
    if (ev.frame) el.addEventListener('click', (e) => {
      if (e.target.closest('.dec')) return;
      let dec = el.querySelector('.dec');
      if (dec) { dec.remove(); return; }
      dec = document.createElement('div'); dec.className = 'dec';
      dec.innerHTML = NL.layers(ev.frame).map((l) => `<div class="ly">${esc(l.name)}</div><table>${l.fields.map((f) => `<tr><td>${esc(f[0])}</td><td>${esc(f[1])}</td></tr>`).join('')}</table>`).join('');
      el.appendChild(dec);
    });
    return el;
  }
  function renderEvents() {
    const box = $('events'); box.innerHTML = '';
    const list = sim.events.filter(evVisible).slice(-400);
    if (!list.length) box.innerHTML = '<div class="empty">아직 이벤트가 없습니다. 장비 터미널에서 <b>ping</b>을 보내 보세요.<br>각 이벤트를 클릭하면 패킷 헤더를 계층별로 볼 수 있습니다.</div>';
    list.forEach((ev) => box.appendChild(evEl(ev)));
    box.scrollTop = box.scrollHeight;
  }
  sim.onEvent = (ev) => {
    if (ev.kind !== 'CMD') { evCount++; $('evCount').textContent = `(${evCount})`; }
    if (!evVisible(ev)) return;
    const box = $('events'), stick = box.scrollHeight - box.scrollTop - box.clientHeight < 80;
    const empty = box.querySelector('.empty'); if (empty) empty.remove();
    box.appendChild(evEl(ev));
    while (box.children.length > 450) box.removeChild(box.firstChild);
    if (stick) box.scrollTop = box.scrollHeight;
  };
  $('evOnlySel').onchange = renderEvents; $('evHideL2').onchange = renderEvents;
  $('evClear').onclick = () => { sim.events = []; evCount = 0; $('evCount').textContent = ''; renderEvents(); };

  /* ---------- 장비 정보 ---------- */
  function renderInfoForm() {
    const d = selDev(), host = d instanceof NL.Host;
    $('hostForm').hidden = !host;
    if (host) { $('fIp').value = d.if0.ip || ''; $('fMask').value = d.if0.mask || ''; $('fGw').value = d.gw || ''; $('fDns').value = d.dns || ''; }
  }
  function renderInfo() {
    if (!$('pane-info').classList.contains('on')) return;
    const d = selDev();
    const txt = d ? d.panel() : sel ? `케이블: ${sel.a.dev.name} ${sel.a.name}  ↔  ${sel.b.dev.name} ${sel.b.name}` : '장비를 선택하면 인터페이스, ARP/MAC/라우팅 테이블 등이 실시간으로 표시됩니다.';
    if ($('info').textContent !== txt) $('info').textContent = txt;
  }
  $('fApply').onclick = () => {
    const d = selDev(); if (!d) return;
    const ip = $('fIp').value.trim(), mask = $('fMask').value.trim() || '255.255.255.0', gw = $('fGw').value.trim(), dns = $('fDns').value.trim();
    runLine(d, `ip ${ip} ${mask}${gw ? ' ' + gw : ''}`);
    if (dns) runLine(d, 'dns ' + dns);
    draw(); renderTerm(); renderInfoForm(); renderInfo();
  };
  $('fDhcp').onclick = () => { const d = selDev(); if (d) { runLine(d, 'ipconfig /renew'); renderTerm(); } };

  /* ---------- 탭 / 가이드 ---------- */
  function tab(name) {
    document.querySelectorAll('#tabs button').forEach((b) => b.classList.toggle('on', b.dataset.tab === name));
    document.querySelectorAll('.pane').forEach((p) => p.classList.toggle('on', p.id === 'pane-' + name));
    if (name === 'info') renderInfo();
    if (name === 'events') { const b = $('events'); b.scrollTop = b.scrollHeight; }
  }
  document.querySelectorAll('#tabs button').forEach((b) => { b.onclick = () => tab(b.dataset.tab); });
  const FREE_GUIDE = `<h2>자유 실습</h2>
<p>직접 토폴로지를 만들어 보세요.</p>
<ol><li>왼쪽에서 장비를 추가하고 드래그로 배치합니다.</li><li><b>🔌 케이블</b>을 누르고 장비 두 개를 차례로 클릭합니다(포트 선택).</li>
<li>장비를 클릭 → 아래 터미널에서 설정합니다. PC는 <code>ip 192.168.1.10 255.255.255.0 192.168.1.1</code>, 라우터/스위치는 Cisco IOS 방식(<code>enable</code> → <code>configure terminal</code>).</li>
<li><code>help</code> 또는 <code>?</code> 로 사용 가능한 명령을 볼 수 있습니다.</li><li>💾 저장 / 🔗 공유 링크로 만든 토폴로지를 보관·공유합니다.</li></ol>
<h3>기억할 것</h3><ul><li>라우터·방화벽 포트는 기본이 꺼져 있습니다 → <code>no shutdown</code></li><li>방화벽은 기본 정책이 전부 차단입니다 → <code>firewall rule permit ...</code></li>
<li>케이블 양 끝 점이 <span style="color:var(--ok)">초록</span>이면 링크 정상, <span style="color:var(--bad)">빨강</span>이면 포트가 내려가 있습니다.</li></ul>`;
  function loadLab(lab) {
    curLab = lab;
    sim.import(lab ? NL.clone(lab.topo) : { devices: [], links: [] });
    evCount = 0; $('evCount').textContent = ''; cableFrom = null; hist.clear();
    $('guide').innerHTML = lab ? `<h2><span class="lv${lab.level === '보안' ? ' sec' : ''}">${lab.level}</span>${esc(lab.title)}</h2><p>${esc(lab.summary)}</p>${lab.guide}` : FREE_GUIDE;
    $('guide').scrollTop = 0; $('selLab').value = lab ? lab.id : '';
    select(null); renderEvents(); defaultHint();
  }
  $('selLab').innerHTML = NL.labs.map((l) => `<option value="${l.id}">[${l.level}] ${esc(l.title)}</option>`).join('') + '<option value="">자유 실습 (빈 토폴로지 / 불러온 파일)</option>';
  $('selLab').onchange = () => loadLab(NL.labs.find((l) => l.id === $('selLab').value) || null);
  $('guide').addEventListener('click', (e) => {
    const el = e.target.closest('pre.run'); if (!el) return;
    const d = sim.dev(el.dataset.dev);
    if (!d) return hint(`장비 <b>${esc(el.dataset.dev)}</b>가 토폴로지에 없습니다.`);
    if (d.cli) d.cli.mode = 'priv'; // 블록은 항상 관리자 모드에서 시작
    el.textContent.split('\n').forEach((l) => l.trim() && !/^enable$/i.test(l.trim()) && runLine(d, l));
    el.classList.add('done');
    select(d);
  });

  /* ---------- 캔버스 상호작용 ---------- */
  function pt(e) { const p = svg.createSVGPoint(); p.x = e.clientX; p.y = e.clientY; return p.matrixTransform(svg.getScreenCTM().inverse()); }
  function setTool(t) { tool = t; cableFrom = null; $('portMenu').hidden = true; svg.classList.toggle('cable', t === 'cable'); document.querySelectorAll('.tool').forEach((b) => b.classList.toggle('on', b.dataset.tool === t)); draw(); defaultHint(); }
  document.querySelectorAll('.tool').forEach((b) => { b.onclick = () => setTool(b.dataset.tool); });
  function pickPort(d, e, cb) {
    const free = d.freePorts();
    if (!free.length) return hint(`<b>${esc(d.name)}</b>에 남은 포트가 없습니다.`);
    if (free.length === 1) return cb(free[0]);
    const m = $('portMenu'), r = $('canvasWrap').getBoundingClientRect();
    m.innerHTML = `<div class="h">${esc(d.name)} — 포트 선택</div>` + free.map((p) => `<button data-p="${p.name}">${p.name}</button>`).join('');
    m.hidden = false;
    m.style.left = Math.min(e.clientX - r.left + 8, r.width - 150) + 'px';
    m.style.top = Math.min(e.clientY - r.top + 8, Math.max(0, r.height - m.offsetHeight - 6)) + 'px';
    m.onclick = (ev) => { const b = ev.target.closest('button'); if (!b) return; m.hidden = true; cb(d.port(b.dataset.p)); };
  }
  let drag = null;
  svg.addEventListener('mousedown', (e) => {
    $('portMenu').hidden = true;
    const g = e.target.closest('[data-dev]'), lk = e.target.closest('[data-link]');
    if (g) {
      const d = sim.dev(g.dataset.dev);
      if (tool === 'cable') {
        return pickPort(d, e, (p) => {
          if (!cableFrom) { cableFrom = p; draw(); return defaultHint(); }
          if (cableFrom.dev === d) return hint('같은 장비끼리는 연결할 수 없습니다.');
          const a = cableFrom; cableFrom = null; sim.connect(a, p); draw();
          hint(`연결됨: <b>${esc(a.dev.name)} ${a.name}</b> ↔ <b>${esc(d.name)} ${p.name}</b>`);
        });
      }
      const p = pt(e); drag = { d, ox: d.x - p.x, oy: d.y - p.y };
      select(d);
    } else if (lk && tool === 'select') select(sim.links.find((l) => l.id === +lk.dataset.link));
    else if (tool === 'select') select(null);
  });
  window.addEventListener('mousemove', (e) => {
    if (!drag) return;
    const p = pt(e); drag.d.x = Math.max(30, Math.min(970, Math.round(p.x + drag.ox))); drag.d.y = Math.max(30, Math.min(500, Math.round(p.y + drag.oy))); draw();
  });
  window.addEventListener('mouseup', () => { drag = null; });
  svg.addEventListener('dblclick', (e) => { if (e.target.closest('[data-dev]')) $('cmd').focus(); });
  document.querySelectorAll('.add').forEach((b) => { b.onclick = () => {
    const n = sim.devices.length, d = sim.addDevice(b.dataset.add, null, 140 + (n % 6) * 140, 110 + (Math.floor(n / 6) % 3) * 150);
    setTool('select'); select(d);
    hint(`<b>${esc(d.name)}</b> 추가됨. 드래그로 옮기고 🔌 케이블로 연결하세요.`);
  }; });
  function del() {
    if (!sel) return hint('삭제할 장비나 케이블을 먼저 선택하세요.');
    if (sel.ports) sim.removeDevice(sel); else sim.disconnect(sel);
    select(null);
  }
  $('btnDel').onclick = del;
  window.addEventListener('keydown', (e) => {
    const typing = /INPUT|SELECT|TEXTAREA/.test(document.activeElement.tagName);
    if (e.key === 'Escape') { setTool('select'); if (typing) document.activeElement.blur(); }
    if (typing) return;
    if (e.key === 'Delete') del();
    else if (e.key === 'c' || e.key === 'C') setTool('cable');
    else if (e.key === ' ') { e.preventDefault(); $('btnPlay').click(); }
  });

  /* ---------- 상단 버튼 ---------- */
  $('btnPlay').onclick = () => { playing = !playing; $('btnPlay').textContent = playing ? '⏸ 일시정지' : '▶ 재생'; };
  $('btnStep').onclick = () => {
    if (playing) $('btnPlay').click();
    if (sim.q.length) sim.advanceTo(sim.q[0].t); else hint('진행할 사건이 없습니다. 터미널에서 명령을 실행해 보세요.');
    drawPackets(); draw();
  };
  $('selSpeed').onchange = () => { speed = +$('selSpeed').value; };
  $('btnNew').onclick = () => { if (!sim.devices.length || confirm('현재 토폴로지를 지우고 빈 화면에서 시작할까요?')) loadLab(null); };
  $('btnSave').onclick = () => {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([JSON.stringify(sim.export(), null, 1)], { type: 'application/json' }));
    a.download = `netlab-${curLab ? curLab.id : 'topology'}.json`; a.click(); URL.revokeObjectURL(a.href);
  };
  $('btnLoad').onclick = () => $('fileLoad').click();
  function loadData(data) { loadLab(null); sim.import(data); select(null); renderEvents(); defaultHint(); }
  $('fileLoad').onchange = (e) => {
    const f = e.target.files[0]; if (!f) return;
    f.text().then((t) => { try { loadData(JSON.parse(t)); hint('토폴로지를 불러왔습니다.'); } catch (err) { hint('파일을 읽을 수 없습니다: ' + esc(err.message)); } });
    e.target.value = '';
  };
  const enc = (o) => btoa(unescape(encodeURIComponent(JSON.stringify(o)))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const dec = (s) => JSON.parse(decodeURIComponent(escape(atob(s.replace(/-/g, '+').replace(/_/g, '/')))));
  $('btnShare').onclick = () => {
    const url = location.href.split('#')[0] + '#t=' + enc(sim.export());
    history.replaceState(null, '', url);
    (navigator.clipboard ? navigator.clipboard.writeText(url) : Promise.reject()).then(() => hint('🔗 공유 링크를 클립보드에 복사했습니다. 이 링크를 열면 같은 토폴로지·설정이 그대로 열립니다.'), () => hint('주소창의 URL을 복사해 공유하세요.'));
  };

  /* ---------- 메인 루프 ---------- */
  // 패킷이 이동 중일 때는 느린 시계(링크 1홉 ≈ 0.65초), 아무 일도 없을 때는 실시간으로 흐릅니다.
  let last = performance.now(), acc = 0;
  function frame(now) {
    const dt = Math.min(now - last, 100); last = now;
    if (playing) sim.advanceTo(sim.time + (sim.transits.length ? (dt * speed * sim.linkDelay) / 650 : dt));
    drawPackets();
    acc += dt;
    if (acc > 400) { acc = 0; renderInfo(); const d = selDev(); if (d && $('prompt').textContent !== d.prompt()) { $('prompt').textContent = d.prompt(); } linkStateCheck(); }
    requestAnimationFrame(frame);
  }
  let linkSig = '';
  function linkStateCheck() { // 포트 상태(no shutdown, err-disabled) 변화 반영
    const s = sim.links.map((l) => (portUp(l.a) && portUp(l.b) ? 1 : 0)).join('') + sim.devices.map((d) => d.name + (d.if0 ? d.if0.ip : '') + (d.ifaces ? d.ifaces.map((i) => i.ip).join() : '')).join();
    if (s !== linkSig) { linkSig = s; if (!drag) draw(); }
  }

  /* ---------- 시작 ---------- */
  let booted = false;
  if (location.hash.startsWith('#t=')) { try { loadData(dec(location.hash.slice(3))); booted = true; hint('공유된 토폴로지를 불러왔습니다.'); } catch (e) { console.warn(e); } }
  if (!booted) loadLab(NL.labs[0]);
  requestAnimationFrame(frame);
})();
