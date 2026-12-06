/* Redstrike AI — animated engagement flow.
   The static diagram is SVG (rebuilt per orientation: horizontal on wide screens, vertical on phones);
   packets, flashes and verdict badges are drawn on a canvas overlay in the same coordinate space. */
(function () {
  'use strict';
  var stage = document.querySelector('.flow-stage');
  if (!stage) return;
  var svg = stage.querySelector('.flow-svg');
  var cv = stage.querySelector('.flow-fx');
  var lineEl = document.querySelector('.flow-line');
  if (!svg || !cv || !cv.getContext) return;
  var ctx = cv.getContext('2d');
  var reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  /* ---- model: u runs along the flow, v across it (0 = main track) ---- */
  var U = { gate: 85, recon: 215, fan0: 290, fan1: 350, chip: 430, rev: 600, conv0: 640, conv1: 700,
            find: 745, recall: 875, adv: 1000, rep: 1130 };
  var LOOP_A = -185, LOOP_B = 185, LOOPB_U = 380;
  var LANES = [
    { id: 'xss',  rev: 'xss-reflected-verify', ok: 'payload executed, not just reflected', no: 'reflection only' },
    { id: 'sqli', rev: 'sqli-blind-verify',    ok: 'condition-controlled differential',   no: 'timing noise' },
    { id: 'ssrf', rev: 'ssrf-cloud-verify',    ok: 'metadata creds reached, redacted',    no: 'preview bot, not the target' },
    { id: 'idor', rev: 'idor-verify',          ok: 'account A read account B',            no: 'own data only' },
    { id: 'jwt',  rev: 'jwt-verify',           ok: 'forged token accepted',               no: 'server rejected the token' }
  ];

  function layout(vertical) {
    if (vertical) {
      var S = 0.72;
      return { vertical: true, W: 400, H: 880, lanes: [-100, -50, 0, 50, 100], half: 118, speed: 150,
               m: function (u, v) { return [200 + v, 22 + u * S]; },
               u: function (x, y) { return (y - 22) / S; } };
    }
    return { vertical: false, W: 1200, H: 440, lanes: [-110, -55, 0, 55, 110], half: 132, speed: 175,
             m: function (u, v) { return [u, 220 + v]; },
             u: function (x) { return x; } };
  }

  var BP = 900;                      /* stage width below which the diagram runs top-to-bottom */
  var L, P = {}, countEl, packets = [], flashes = [], badges = [], logQ = [];
  var T = 0, spawnT = 0, logT = 0, findN = 0, idN = 30, quiet = false, SC = 1, DPR = 1;

  function f1(n) { return n.toFixed(1); }
  function rnd(a, b) { return a + Math.random() * (b - a); }

  /* path from flow-space commands: ['M',u,v,'L',u,v,'Q',u,v,u,v,'C',u,v,u,v,u,v] (affine map keeps curves exact) */
  function d(c) {
    var out = [], i = 0;
    while (i < c.length) {
      var cmd = c[i++], n = cmd === 'C' ? 3 : cmd === 'Q' ? 2 : 1, pts = [];
      for (var k = 0; k < n; k++) { var p = L.m(c[i++], c[i++]); pts.push(f1(p[0]) + ' ' + f1(p[1])); }
      out.push(cmd + pts.join(' '));
    }
    return out.join(' ');
  }
  /* rect perpendicular to the flow at u, centred on v */
  function perp(u, v, half, thick) {
    var c = L.m(u, v);
    return L.vertical ? [c[0] - half, c[1] - thick / 2, half * 2, thick] : [c[0] - thick / 2, c[1] - half, thick, half * 2];
  }
  function rectEl(r, cls, rx) {
    return '<rect x="' + f1(r[0]) + '" y="' + f1(r[1]) + '" width="' + f1(r[2]) + '" height="' + f1(r[3]) +
           '" rx="' + (rx == null ? Math.min(r[2], r[3]) / 2 : rx) + '" class="' + cls + '"/>';
  }
  function txt(x, y, cls, s, anchor, extra) {
    return '<text x="' + f1(x) + '" y="' + f1(y) + '" class="' + cls + '" text-anchor="' + (anchor || 'middle') + '"' + (extra || '') + '>' + s + '</text>';
  }
  /* station label: above/below on wide screens, right/left on phones */
  function label(u, h, v, dist, title, sub) {
    var c = L.m(u, 0);
    if (!L.vertical) {
      return h === 'above'
        ? txt(c[0], c[1] - dist - 17, 'fl-t', title) + txt(c[0], c[1] - dist, 'fl-s', sub)
        : txt(c[0], c[1] + dist + 10, 'fl-t', title) + txt(c[0], c[1] + dist + 27, 'fl-s', sub);
    }
    var a = v === 'left' ? 'end' : 'start', x = c[0] + (v === 'left' ? -dist : dist);
    return txt(x, c[1] - 3, 'fl-t', title, a) + txt(x, c[1] + 13, 'fl-s', sub, a);
  }

  function build() {
    L = layout(stage.clientWidth < BP);
    stage.classList.toggle('is-v', L.vertical);
    var lv = L.lanes, V = L.vertical, h = '', i;
    var r = { 'in': d(['M', 0, 0, 'L', U.recon, 0]), out: d(['M', U.find, 0, 'L', U.adv, 0]), rep: d(['M', U.adv, 0, 'L', U.rep, 0]) };
    for (i = 0; i < 5; i++) {
      r['lane' + i] = d(['M', U.recon, 0, 'L', U.fan0, 0, 'C', U.fan0 + 32, 0, U.fan1 - 32, lv[i], U.fan1, lv[i], 'L', U.rev, lv[i]]);
      r['acc' + i] = d(['M', U.rev, lv[i], 'L', U.conv0, lv[i], 'C', U.conv0 + 32, lv[i], U.conv1 - 32, 0, U.conv1, 0, 'L', U.find, 0]);
    }
    r.loopA = d(['M', U.find, 0, 'L', U.find, LOOP_A + 22, 'Q', U.find, LOOP_A, U.find - 22, LOOP_A,
                 'L', U.recon + 22, LOOP_A, 'Q', U.recon, LOOP_A, U.recon, LOOP_A + 22, 'L', U.recon, 0]);
    r.loopB = d(['M', U.adv, 0, 'L', U.adv, LOOP_B - 22, 'Q', U.adv, LOOP_B, U.adv - 22, LOOP_B,
                 'L', LOOPB_U + 22, LOOP_B, 'Q', LOOPB_U, LOOP_B, LOOPB_U, LOOP_B - 22, 'L', LOOPB_U, lv[4]]);
    r.tail = d(['M', LOOPB_U, lv[4], 'L', U.rev, lv[4]]);

    svg.setAttribute('viewBox', '0 0 ' + L.W + ' ' + L.H);
    svg.style.aspectRatio = L.W + ' / ' + L.H;

    h += '<defs>' +
      '<marker id="fl-a" viewBox="0 0 8 8" refX="5" refY="4" markerWidth="7" markerHeight="7" orient="auto"><path d="M0 .5 7 4 0 7.5z" class="fl-arrow"/></marker>' +
      '<marker id="fl-ar" viewBox="0 0 8 8" refX="5" refY="4" markerWidth="7" markerHeight="7" orient="auto"><path d="M0 .5 7 4 0 7.5z" class="fl-arrow red"/></marker>' +
      '</defs>';

    /* tracks */
    var tracks = [r['in'], r.out, r.rep];
    for (i = 0; i < 5; i++) tracks.push(r['lane' + i], r['acc' + i]);
    tracks.forEach(function (p) { h += '<path d="' + p + '" class="fl-track-glow"/>'; });
    tracks.forEach(function (p) { h += '<path d="' + p + '" class="fl-track"/>'; });

    /* feedback loops, stopped short of the nodes so the arrowheads show */
    h += '<path class="fl-loop" marker-end="url(#fl-a)" d="' + d(['M', U.find, -26, 'L', U.find, LOOP_A + 22, 'Q', U.find, LOOP_A, U.find - 22, LOOP_A,
         'L', U.recon + 22, LOOP_A, 'Q', U.recon, LOOP_A, U.recon, LOOP_A + 22, 'L', U.recon, -31]) + '"/>';
    h += '<path class="fl-loop red" marker-end="url(#fl-ar)" d="' + d(['M', U.adv, 47, 'L', U.adv, LOOP_B - 22, 'Q', U.adv, LOOP_B, U.adv - 22, LOOP_B,
         'L', LOOPB_U + 22, LOOP_B, 'Q', LOOPB_U, LOOP_B, LOOPB_U, LOOP_B - 22, 'L', LOOPB_U, lv[4] + 9]) + '"/>';

    /* invisible routes the packets travel on */
    for (var k in r) h += '<path data-r="' + k + '" d="' + r[k] + '" fill="none" stroke="none"/>';

    /* gates */
    h += rectEl(perp(U.gate, 0, 42, 16), 'fl-gate-glow') + rectEl(perp(U.gate, 0, 34, 5), 'fl-gate');
    h += rectEl(perp(U.recall, 0, 42, 16), 'fl-gate-glow') + rectEl(perp(U.recall, 0, 34, 5), 'fl-gate');
    h += rectEl(perp(U.rev, 0, L.half + 8, 18), 'fl-rev-glow') + rectEl(perp(U.rev, 0, L.half, 4), 'fl-rev');
    h += rectEl(perp(U.adv, 0, 48, 26), 'fl-adv-glow') + rectEl(perp(U.adv - 5, 0, 40, 4), 'fl-adv') + rectEl(perp(U.adv + 5, 0, 40, 4), 'fl-adv');

    /* recon node */
    var c = L.m(U.recon, 0);
    h += '<circle cx="' + c[0] + '" cy="' + c[1] + '" r="22" class="fl-node"/>' +
         '<circle cx="' + c[0] + '" cy="' + c[1] + '" r="13" class="fl-ring"/>' +
         '<circle cx="' + c[0] + '" cy="' + c[1] + '" r="2.5" fill="#ff5a52"/>';
    /* findings node */
    c = L.m(U.find, 0);
    h += rectEl([c[0] - 23, c[1] - 23, 46, 46], 'fl-node', 10) + txt(c[0], c[1] + 5, 'fl-count', '00');
    /* report document */
    c = L.m(U.rep, 0);
    h += rectEl([c[0] - 17, c[1] - 21, 34, 42], 'fl-doc', 4);
    [[-10, 4, ' red'], [-3, 10, ''], [4, 10, ''], [11, 6, '']].forEach(function (l) {
      h += '<line x1="' + (c[0] - 10) + '" y1="' + (c[1] + l[0]) + '" x2="' + (c[0] + l[1]) + '" y2="' + (c[1] + l[0]) + '" class="fl-doc-line' + l[2] + '"/>';
    });
    /* executor chips */
    var cw = V ? 46 : 50, ch = V ? 22 : 24;
    lv.forEach(function (v, j) {
      var p = L.m(U.chip, v);
      h += rectEl([p[0] - cw / 2, p[1] - ch / 2, cw, ch], 'fl-chip', 6) + txt(p[0], p[1] + 4, 'fl-chip-t', LANES[j].id);
    });

    /* labels */
    h += label(U.gate, 'above', 'right', V ? 46 : 44, 'Authorize', V ? 'scope · approvals' : 'scope · RoE · approvals');
    h += label(U.recon, 'below', 'right', V ? 32 : 34, 'Recon', V ? 'surface ledger' : 'osint → host → content → js');
    h += label(U.find, 'below', 'right', V ? 34 : 34, 'Findings', 'accepted only');
    h += label(U.recall, 'below', 'right', V ? 46 : 44, 'Recall audit', 'blocked ≠ covered');
    h += label(U.adv, 'above', 'left', V ? 54 : 52, V ? 'Adversary' : 'Exhaustion adversary', V ? 'cross-model gate' : 'different model · hard gate');
    h += label(U.rep, 'below', 'right', V ? 28 : 30, 'Report', 'client-ready');
    var p0;
    if (!V) {
      p0 = L.m(U.chip, lv[0] - 30); h += txt(p0[0], p0[1], 'fl-l', 'per-class executors');
      p0 = L.m(U.chip, lv[4] + 36); h += txt(p0[0], p0[1], 'fl-l', '+100 more');
      p0 = L.m(U.rev, -L.half - 16); h += txt(p0[0], p0[1], 'fl-k', '&lt;class&gt;-verify');
      p0 = L.m(U.rev, L.half + 24); h += txt(p0[0], p0[1], 'fl-s', 'independent · fresh context');
      p0 = L.m(480, LOOP_A - 9); h += txt(p0[0], p0[1], 'fl-l', 'new surface → back to recon');
      p0 = L.m(690, LOOP_B + 18); h += txt(p0[0], p0[1], 'fl-l red', 'gap found → reopen the hunt');
    } else {
      p0 = L.m(U.chip - 48, 0); h += txt(p0[0], p0[1] + 4, 'fl-l', 'per-class executors');
      p0 = L.m(U.rev, 0); h += txt(p0[0], p0[1] - 34, 'fl-k', '&lt;class&gt;-verify') + txt(p0[0], p0[1] - 18, 'fl-s', 'fresh context');
      var ya = L.m((U.recon + U.find) / 2, 0)[1], xa = L.m(0, LOOP_A)[0] + 21;
      h += txt(xa, ya, 'fl-l', 'new surface → recon', 'middle', ' transform="rotate(-90 ' + f1(xa) + ' ' + f1(ya) + ')"');
      var yb = L.m((LOOPB_U + U.adv) / 2, 0)[1], xb = L.m(0, LOOP_B)[0] - 8;
      h += txt(xb, yb, 'fl-l red', 'gap found → reopen hunt', 'middle', ' transform="rotate(-90 ' + f1(xb) + ' ' + f1(yb) + ')"');
    }

    svg.innerHTML = h;
    P = {};
    Array.prototype.forEach.call(svg.querySelectorAll('[data-r]'), function (el) {
      P[el.getAttribute('data-r')] = { el: el, len: el.getTotalLength() };
    });
    countEl = svg.querySelector('.fl-count');
    packets = []; flashes = []; badges = []; logQ = [];
    T = 0; spawnT = 0; findN = 0; idN = 30;
  }

  function size() {
    var sr = svg.getBoundingClientRect(), st = stage.getBoundingClientRect();
    if (!sr.width) return;
    DPR = Math.min(window.devicePixelRatio || 1, 2);
    SC = sr.width / L.W;
    cv.style.left = (sr.left - st.left) + 'px'; cv.style.top = (sr.top - st.top) + 'px';
    cv.style.width = sr.width + 'px'; cv.style.height = sr.height + 'px';
    cv.width = Math.round(sr.width * DPR); cv.height = Math.round(sr.height * DPR);
    ctx.setTransform(DPR * SC, 0, 0, DPR * SC, 0, 0);
    /* keep labels legible when the wide diagram is scaled down */
    svg.style.setProperty('--fz', L.vertical ? 1 : Math.min(1.15, Math.max(1, 0.95 / SC)).toFixed(3));
  }

  /* ---- simulation ---- */
  function pad3(n) { return ('00' + n).slice(-3); }
  function log(html) { if (quiet) return; logQ.push(html); if (logQ.length > 3) logQ.shift(); }
  function flash(kind, a) { flashes.push({ kind: kind, a: a, t: 0, d: kind === 'rev' ? 0.7 : 0.55 }); }
  function badge(lane, ok) { badges.push({ lane: lane, ok: ok, t: 0 }); if (badges.length > 2) badges.shift(); }

  function newPacket(kind, x, y, lane, color) {
    var p = { kind: '', seg: '', s: 0, x: x, y: y, lastU: 0, hold: 0, lane: lane || 0, color: color || 'probe', trail: [], dead: 0, gone: false };
    go(p, kind); packets.push(p); return p;
  }
  function go(p, kind) {
    p.kind = kind; p.seg = (kind === 'lane' || kind === 'acc') ? kind + p.lane : kind;
    p.s = 0; p.lastU = L.u(p.x, p.y);
  }
  function spawn() { var s = P['in'].el.getPointAtLength(0); newPacket('in', s.x, s.y); }

  function cross(p) {
    var u = L.u(p.x, p.y), a = p.lastU; p.lastU = u;
    if (p.kind === 'in' && a < U.gate && u >= U.gate) flash('gate', U.gate);
    else if ((p.kind === 'lane' || p.kind === 'tail') && a < U.chip && u >= U.chip) flash('chip', p.lane);
    else if (p.kind === 'out' && a < U.recall && u >= U.recall) flash('gate', U.recall);
  }

  function arrive(p) {
    switch (p.kind) {
      case 'in':
        flash('node', 'recon'); p.lane = (Math.random() * 5) | 0; go(p, 'lane'); break;
      case 'loopA':
        flash('node', 'recon');
        log('<b>recon</b> new surface from ' + p.fid + ' <span class="dim">· re-converging</span>');
        p.lane = (Math.random() * 5) | 0; go(p, 'lane'); break;
      case 'lane': case 'tail':
        p.hold = 0.45; flash('rev', p.lane); break;
      case 'acc':
        findN++; countEl.textContent = findN < 10 ? '0' + findN : String(findN); flash('node', 'find');
        if (Math.random() < 0.24 && packets.length < 22) newPacket('loopA', p.x, p.y, 0, 'probe').fid = p.fid;
        go(p, 'out'); break;
      case 'out':
        p.hold = 0.35; flash('adv'); break;
      case 'loopB':
        go(p, 'tail'); break;
      case 'rep':
        flash('node', 'rep');
        log('<b>report</b> ' + p.fid + ' added <span class="dim">· accepted findings only</span>');
        p.gone = true; break;
    }
  }

  function resolve(p) {
    if (p.kind === 'out') {
      if (Math.random() < 0.17 && packets.length < 22) {
        newPacket('loopB', p.x, p.y, 4, 'gap');
        log('<b>exhaustion-adversary</b> <b class="gap">GAP FOUND</b> jwt depth unproven <span class="dim">· reopening the hunt</span>');
      }
      go(p, 'rep'); return;
    }
    var ln = LANES[p.lane];
    if (Math.random() < (p.kind === 'tail' ? 0.8 : 0.6)) {
      p.color = 'ok'; p.fid = 'RS-2026-' + pad3(++idN); badge(p.lane, true);
      log('<b>' + ln.rev + '</b> <b class="ok">ACCEPTED</b> ' + p.fid + ' <span class="dim">· ' + ln.ok + '</span>');
      go(p, 'acc');
    } else {
      p.dead = 1e-4; p.color = 'no'; badge(p.lane, false);
      log('<b>' + ln.rev + '</b> <b class="no">REJECTED</b> <span class="dim">· ' + ln.no + '</span>');
    }
  }

  function step(dt) {
    T += dt;
    if ((spawnT -= dt) <= 0) { if (packets.length < 20) spawn(); spawnT = rnd(0.45, 0.9); }
    for (var i = packets.length - 1; i >= 0; i--) {
      var p = packets[i];
      if (p.dead) { p.dead += dt; p.y += 16 * dt; if (p.dead > 0.9) packets.splice(i, 1); continue; }
      if (p.hold > 0) { p.hold -= dt; if (p.hold <= 0) resolve(p); }
      else {
        p.s += L.speed * dt;
        var seg = P[p.seg], pt = seg.el.getPointAtLength(Math.min(p.s, seg.len));
        p.x = pt.x; p.y = pt.y;
        cross(p);
        if (p.s >= seg.len) arrive(p);
      }
      p.trail.push(p.x, p.y); if (p.trail.length > 36) p.trail.splice(0, 2);
      if (p.gone) packets.splice(i, 1);
    }
    for (i = flashes.length - 1; i >= 0; i--) if ((flashes[i].t += dt) > flashes[i].d) flashes.splice(i, 1);
    for (i = badges.length - 1; i >= 0; i--) if ((badges[i].t += dt) > 1.25) badges.splice(i, 1);
    logT -= dt;
    if (logT <= 0 && logQ.length && lineEl) { lineEl.innerHTML = logQ.shift(); logT = 1.6; }
  }

  /* ---- drawing ---- */
  function glow(color, blur) { ctx.shadowColor = color; ctx.shadowBlur = blur * DPR * SC; }
  function noGlow() { ctx.shadowBlur = 0; }
  function rr(x, y, w, h, r) {
    ctx.beginPath();
    ctx.moveTo(x + r, y); ctx.lineTo(x + w - r, y); ctx.quadraticCurveTo(x + w, y, x + w, y + r);
    ctx.lineTo(x + w, y + h - r); ctx.quadraticCurveTo(x + w, y + h, x + w - r, y + h);
    ctx.lineTo(x + r, y + h); ctx.quadraticCurveTo(x, y + h, x, y + h - r);
    ctx.lineTo(x, y + r); ctx.quadraticCurveTo(x, y, x + r, y); ctx.closePath();
  }
  function fillR(r) { ctx.fillRect(r[0], r[1], r[2], r[3]); }

  function ambient() {
    /* recon radar sweep */
    var c = L.m(U.recon, 0), a0 = T * 2.4;
    ctx.lineWidth = 1.4;
    for (var k = 0; k < 10; k++) {
      var a = a0 - k * 0.12;
      ctx.strokeStyle = 'rgba(255,90,82,' + ((1 - k / 10) * 0.6).toFixed(3) + ')';
      ctx.beginPath(); ctx.moveTo(c[0], c[1]); ctx.lineTo(c[0] + Math.cos(a) * 12.5, c[1] + Math.sin(a) * 12.5); ctx.stroke();
    }
    /* reviewer scanner */
    var pos = Math.sin(T * 1.1) * (L.half - 16);
    glow('rgba(255,255,255,.95)', 14); ctx.fillStyle = 'rgba(255,255,255,.95)';
    fillR(perp(U.rev, pos, 13, 6)); noGlow();
    /* adversary pulse */
    var k2 = 0.35 + 0.25 * Math.sin(T * 3.2);
    glow('rgba(255,40,40,' + k2.toFixed(3) + ')', 16); ctx.fillStyle = 'rgba(255,64,64,' + (k2 * 0.6).toFixed(3) + ')';
    fillR(perp(U.adv - 5, 0, 40, 4)); fillR(perp(U.adv + 5, 0, 40, 4)); noGlow();
  }

  function drawFlash(f) {
    var k = 1 - f.t / f.d, r, c;
    if (f.kind === 'gate') {
      glow('rgba(255,255,255,.95)', 18); ctx.fillStyle = 'rgba(255,255,255,' + k.toFixed(3) + ')';
      fillR(perp(f.a, 0, 34, 5)); noGlow();
    } else if (f.kind === 'chip') {
      c = L.m(U.chip, L.lanes[f.a]);
      var cw = L.vertical ? 46 : 50, ch = L.vertical ? 22 : 24;
      rr(c[0] - cw / 2, c[1] - ch / 2, cw, ch, 6);
      ctx.fillStyle = 'rgba(236,42,42,' + (0.22 * k).toFixed(3) + ')'; ctx.fill();
      glow('rgba(255,60,50,.9)', 14); ctx.lineWidth = 1.4;
      ctx.strokeStyle = 'rgba(255,90,82,' + k.toFixed(3) + ')'; ctx.stroke(); noGlow();
    } else if (f.kind === 'rev') {
      glow('rgba(255,255,255,1)', 22); ctx.fillStyle = 'rgba(255,255,255,' + k.toFixed(3) + ')';
      fillR(perp(U.rev, L.lanes[f.a], 20, 7)); noGlow();
    } else if (f.kind === 'adv') {
      glow('rgba(255,50,40,1)', 22); ctx.fillStyle = 'rgba(255,90,82,' + k.toFixed(3) + ')';
      fillR(perp(U.adv - 5, 0, 40, 4)); fillR(perp(U.adv + 5, 0, 40, 4)); noGlow();
    } else if (f.kind === 'node') {
      c = L.m(U[f.a], 0);
      var rad = 26 + 20 * (f.t / f.d);
      ctx.lineWidth = 1.2;
      ctx.strokeStyle = (f.a === 'recon' ? 'rgba(255,90,82,' : 'rgba(255,255,255,') + (0.7 * k).toFixed(3) + ')';
      if (f.a === 'recon') { ctx.beginPath(); ctx.arc(c[0], c[1], rad, 0, Math.PI * 2); ctx.stroke(); }
      else { rr(c[0] - rad, c[1] - rad, rad * 2, rad * 2, 10 + rad * 0.2); ctx.stroke(); }
    }
  }

  function drawPacket(p) {
    var tr = p.trail, n = tr.length, i, white = p.color === 'ok';
    if (p.dead) {
      var k = Math.max(0, 1 - p.dead / 0.9);
      ctx.strokeStyle = 'rgba(255,90,82,' + k.toFixed(3) + ')'; ctx.lineWidth = 1.6;
      ctx.beginPath(); ctx.moveTo(p.x - 4, p.y - 4); ctx.lineTo(p.x + 4, p.y + 4);
      ctx.moveTo(p.x + 4, p.y - 4); ctx.lineTo(p.x - 4, p.y + 4); ctx.stroke();
      return;
    }
    ctx.lineWidth = 2.4; ctx.lineCap = 'round';
    for (i = 2; i < n; i += 2) {
      var a = Math.pow(i / n, 1.4) * 0.7;
      ctx.strokeStyle = white ? 'rgba(255,255,255,' + a.toFixed(3) + ')' : 'rgba(255,60,50,' + a.toFixed(3) + ')';
      ctx.beginPath(); ctx.moveTo(tr[i - 2], tr[i - 1]); ctx.lineTo(tr[i], tr[i + 1]); ctx.stroke();
    }
    var s = p.hold > 0 ? 8 + Math.sin(T * 24) * 1.4 : 7;
    glow(white ? 'rgba(255,255,255,1)' : 'rgba(255,50,40,1)', 16);
    ctx.fillStyle = white ? '#ffffff' : '#ff5046';
    rr(p.x - s / 2, p.y - s / 2, s, s, 1.5); ctx.fill(); ctx.fill(); noGlow();
  }

  function drawBadge(b) {
    var t = b.t, k = t < 0.12 ? t / 0.12 : t > 0.95 ? Math.max(0, 1 - (t - 0.95) / 0.3) : 1;
    var label = b.ok ? 'ACCEPTED' : 'REJECTED';
    ctx.font = '600 9.5px "Geist Mono", ui-monospace, monospace';
    var w = ctx.measureText(label).width + 14, h = 17, x, y;
    var c = L.m(U.rev, L.lanes[b.lane]);
    if (L.vertical) { x = c[0] - w / 2; y = c[1] + 9; } else { x = c[0] + 9; y = c[1] - h / 2; }
    ctx.globalAlpha = k;
    rr(x, y, w, h, h / 2);
    if (b.ok) { ctx.fillStyle = '#f4f4f5'; ctx.fill(); ctx.fillStyle = '#0b0b0c'; }
    else { ctx.fillStyle = 'rgba(38,10,10,.96)'; ctx.fill(); ctx.strokeStyle = 'rgba(255,90,82,.8)'; ctx.lineWidth = 1; ctx.stroke(); ctx.fillStyle = '#ff5a52'; }
    ctx.textAlign = 'center'; ctx.textBaseline = 'middle';
    ctx.fillText(label, x + w / 2, y + h / 2 + 0.5);
    if (!b.ok) { ctx.fillRect(x + 7, y + h / 2, w - 14, 1); }
    ctx.globalAlpha = 1;
  }

  function draw() {
    ctx.clearRect(-20, -20, L.W + 40, L.H + 40);
    ambient();
    var i;
    for (i = 0; i < flashes.length; i++) drawFlash(flashes[i]);
    for (i = 0; i < packets.length; i++) drawPacket(packets[i]);
    for (i = 0; i < badges.length; i++) drawBadge(badges[i]);
  }

  /* fast-forward so the diagram is already busy when it scrolls into view */
  function warm(seconds) {
    quiet = true;
    for (var t = 0; t < seconds; t += 1 / 30) step(1 / 30);
    quiet = false;
  }

  /* ---- run loop ---- */
  var running = false, raf = 0, last = 0;
  function frame(ts) {
    if (!running) return;
    raf = requestAnimationFrame(frame);
    var dt = last ? Math.min(0.05, (ts - last) / 1000) : 0.016; last = ts;
    step(dt); draw();
  }
  function start() { if (running || reduce) return; running = true; last = 0; raf = requestAnimationFrame(frame); }
  function stop() { running = false; cancelAnimationFrame(raf); }

  function init() {
    build(); size(); warm(reduce ? 10 : 8);
    if (reduce && lineEl) lineEl.innerHTML = '<b>ssrf-cloud-verify</b> <b class="ok">ACCEPTED</b> RS-2026-031 <span class="dim">· metadata creds reached, redacted</span>';
    draw();
  }
  init();

  var vertical = L.vertical, rt;
  function onResize() {
    clearTimeout(rt);
    rt = setTimeout(function () {
      if ((stage.clientWidth < BP) !== vertical) { vertical = !vertical; init(); }
      else { size(); draw(); }
    }, 120);
  }
  if ('ResizeObserver' in window) new ResizeObserver(onResize).observe(stage);
  else window.addEventListener('resize', onResize);
  if (document.fonts && document.fonts.ready) document.fonts.ready.then(function () { draw(); });

  if ('IntersectionObserver' in window) {
    new IntersectionObserver(function (e) { e[0].isIntersecting ? start() : stop(); }, { rootMargin: '100px' }).observe(stage);
  } else { start(); }
  document.addEventListener('visibilitychange', function () {
    if (document.hidden) stop();
    else if (stage.getBoundingClientRect().top < window.innerHeight && stage.getBoundingClientRect().bottom > 0) start();
  });
})();
