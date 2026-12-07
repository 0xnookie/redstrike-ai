/* Redstrike AI — animated three-tier architecture.
   Tier 1 recon feeds Tier 2 executor/reviewer pairs, whose accepted findings feed the Tier 3 red team,
   which in turn dispatches and steers the tiers below. Every hand-off rides a typed contract "bus".
   The static structure is SVG (wide: stacked bands with a label gutter; phones: a compact stack);
   packets, flashes and verdict badges are drawn on a canvas overlay in the same coordinate space. */
(function () {
  'use strict';
  var stage = document.querySelector('.tiers-stage');
  if (!stage) return;
  var svg = stage.querySelector('.tiers-svg');
  var cv = stage.querySelector('.tiers-fx');
  var lineEl = document.querySelector('.tiers-line');
  if (!svg || !cv || !cv.getContext) return;
  var ctx = cv.getContext('2d');
  var reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  /* ---- content ---- */
  var CLASSES = [
    { id: 'xss',     ag: 'xss-reflected',  rev: 'xss-reflected-verify',  at: '/search?q=',            ok: 'payload executed, not just reflected', no: 'reflection only' },
    { id: 'sqli',    ag: 'sqli-blind',     rev: 'sqli-blind-verify',     at: '/api/orders?sort=',     ok: 'condition-controlled differential',    no: 'timing noise' },
    { id: 'ssrf',    ag: 'ssrf-inband',    rev: 'ssrf-inband-verify',    at: '/api/fetch?url=',       ok: 'internal host fetched in-band',        no: 'by-design URL preview' },
    { id: 'idor',    ag: 'idor',           rev: 'idor-verify',           at: '/api/invoices/{id}',    ok: 'account A read account B',             no: 'own data only' },
    { id: 'jwt',     ag: 'jwt',            rev: 'jwt-verify',            at: 'Authorization: Bearer', ok: 'forged token accepted',                no: 'server rejected the token' },
    { id: 'ssti',    ag: 'ssti',           rev: 'ssti-verify',           at: '/preview?tpl=',         ok: 'expression evaluated, engine named',   no: 'reflected, not evaluated' },
    { id: 'oauth',   ag: 'oauth',          rev: 'oauth-verify',          at: '/oauth/authorize',      ok: 'code leaked via redirect_uri',         no: 'only an open redirect' },
    { id: 'xxe',     ag: 'xxe-inband',     rev: 'xxe-inband-verify',     at: '/import',               ok: 'external entity resolved',             no: 'internal entity only' },
    { id: 'graphql', ag: 'graphql',        rev: 'graphql-verify',        at: '/graphql',              ok: 'field-level authz bypass',             no: 'introspection alone' },
    { id: 'cors',    ag: 'cors',           rev: 'cors-verify',           at: '/api/account',          ok: 'credentialed cross-origin read',       no: 'ACAO * over public data' },
    { id: 'race',    ag: 'race-condition', rev: 'race-condition-verify', at: '/api/coupons/redeem',   ok: 'single-use coupon redeemed twice',     no: 'serial baseline reproduces it' },
    { id: 'cloud',   ag: 'cloud',          rev: 'cloud-verify',          at: 'storage bucket',        ok: 'benign API call succeeded',            no: 'listing denied' },
    { id: 'k8s',     ag: 'k8s-attacks',    rev: 'k8s-attacks-verify',    at: 'kubelet :10250',        ok: 'permission exercised benignly',        no: 'can-i only, never exercised' },
    { id: 'ad-adcs', ag: 'ad-adcs',        rev: 'ad-adcs-verify',        at: 'cert templates',        ok: 'cert issued + PKINIT auth, revoked',   no: 'template not enrollable' }
  ];
  var RECON = [
    '<b>osint</b> 212 subdomains from certificate transparency <span class="dim">· passive</span>',
    '<b>host-discovery</b> 14 live hosts, 9 services <span class="dim">· surface ledger</span>',
    '<b>content-discovery</b> 38 paths from a target-specific wordlist',
    '<b>js-analysis</b> 61 endpoints, 4 DOM sinks <span class="dim">· feeds xss-context</span>'
  ];
  var MISSIONS = [
    { id: 'orchestrator', log: '<b>orchestrator</b> scope confirmed <span class="dim">· dispatching recon</span>' },
    { id: 'bug-bounty',   log: '<b>bug-bounty</b> program scope parsed <span class="dim">· owns goal, budget and RoE</span>' },
    { id: 'ctf-solver',   log: '<b>ctf-solver</b> challenge classified <span class="dim">· driving the right hunters</span>' }
  ];
  var CAPS = ['cve-intel', 'param-opt', 'attack-chain', 'exploit-gen'];
  var STATIONS = [
    ['OSINT', 'passive intel', 'osint'], ['Host discovery', 'hosts · ports', 'host'],
    ['Content discovery', 'crawl · wordlists', 'content'], ['JS analysis', 'endpoints · sinks', 'js']
  ];

  /* ---- geometry (wide + phone) ---- */
  function layout(v) {
    var G = { v: v, cards: {}, chips: [] }, i;
    function card(id, x, y, w, h, ms) { G.cards[id] = { x: x, y: y, w: w, h: h, ms: !!ms }; }
    if (!v) {
      G.W = 1200; G.H = 628; G.r = 12; G.speed = 190; G.ps = 7; G.off = 16; G.bf = 9.5;
      G.bx0 = 16; G.bx1 = 1184;
      G.bands = [{ t: 3, y0: 16, y1: 176 }, { t: 2, y0: 236, y1: 416 }, { t: 1, y0: 476, y1: 612 }];
      card('orchestrator', 300, 96, 104, 38, 1); card('bug-bounty', 420, 96, 104, 38, 1); card('ctf-solver', 540, 96, 104, 38, 1);
      card('cve-intel', 680, 96, 104, 38); card('param-opt', 800, 96, 104, 38);
      card('attack-chain', 920, 96, 104, 38); card('exploit-gen', 1040, 96, 104, 38);
      G.rep = { x: 1140, y: 96, w: 34, h: 42 };
      G.rail = 300; G.mbus = 146; G.c2eY = 146; G.e2rY = 146; G.side = 1; /* T3 hand-offs run under the cards */
      G.busUp = 212; G.busDn = 200; G.busA = 446;
      G.rev = { y: 262, x0: 360, x1: 1100 };
      G.kw = 72; G.kh = 24;
      for (i = 0; i < 7; i++) G.chips.push({ x: 400 + 100 * i, y: 312 });
      for (i = 0; i < 7; i++) G.chips.push({ x: 450 + 100 * i, y: 364 });
      G.t1y = 540; G.t1x0 = 330; G.st = [430, 590, 750, 910]; G.sr = 18; G.led = 1110; G.lw = 40; G.lh = 46;
      G.more = '+80 more';
    } else {
      G.W = 420; G.H = 548; G.r = 7; G.speed = 120; G.ps = 6; G.off = 14; G.bf = 8.5;
      G.bx0 = 6; G.bx1 = 414;
      G.bands = [{ t: 3, y0: 8, y1: 152 }, { t: 2, y0: 202, y1: 380 }, { t: 1, y0: 430, y1: 540 }];
      card('orchestrator', 92, 70, 96, 32, 1); card('bug-bounty', 196, 70, 96, 32, 1); card('ctf-solver', 300, 70, 96, 32, 1);
      card('cve-intel', 76, 124, 88, 32); card('param-opt', 170, 124, 88, 32);
      card('attack-chain', 264, 124, 88, 32); card('exploit-gen', 358, 124, 88, 32);
      G.rep = { x: 392, y: 36, w: 24, h: 30 };
      G.rail = 18; G.c2eY = 97; G.e2rY = 62; G.side = -1; /* T3 hand-offs run above the cards */
      G.busUp = 182; G.busDn = 172; G.busA = 406;
      G.rev = { y: 248, x0: 34, x1: 404 };
      G.kw = 70; G.kh = 22;
      for (i = 0; i < 4; i++) G.chips.push({ x: 70 + 96 * i, y: 290 });
      for (i = 0; i < 3; i++) G.chips.push({ x: 118 + 96 * i, y: 334 });
      G.t1y = 486; G.t1x0 = 34; G.st = [84, 156, 228, 300]; G.sr = 13; G.led = 372; G.lw = 32; G.lh = 38;
      G.more = '+90 more';
    }
    return G;
  }

  var BP = 900;                      /* stage width below which the compact phone layout is used */
  var G, P = {}, countEl, packets = [], flashes = [], badges = [], logQ = [], queue = [], prio = [], legs = [];
  var T = 0, dispT = 0, capT = 2, missionT = 11, logT = 0, active = 0, ledN = 96, idN = 40, reconI = 0, capI = 0;
  var quiet = false, SC = 1, DPR = 1;

  function f1(n) { return n.toFixed(1); }
  function rnd(a, b) { return a + Math.random() * (b - a); }
  function pad3(n) { return ('00' + n).slice(-3); }

  /* orthogonal polyline -> path with rounded corners */
  function ortho(pts) {
    var q = [pts[0]], i;
    for (i = 1; i < pts.length; i++) {
      var a = q[q.length - 1], b = pts[i];
      if (Math.abs(a[0] - b[0]) > 0.01 || Math.abs(a[1] - b[1]) > 0.01) q.push(b);
    }
    var s = 'M' + f1(q[0][0]) + ' ' + f1(q[0][1]);
    for (i = 1; i < q.length - 1; i++) {
      var p0 = q[i - 1], p1 = q[i], p2 = q[i + 1];
      var d1 = Math.hypot(p1[0] - p0[0], p1[1] - p0[1]), d2 = Math.hypot(p2[0] - p1[0], p2[1] - p1[1]);
      var r = Math.min(G.r, d1 / 2, d2 / 2);
      var ax = p1[0] - (p1[0] - p0[0]) / d1 * r, ay = p1[1] - (p1[1] - p0[1]) / d1 * r;
      var bx = p1[0] + (p2[0] - p1[0]) / d2 * r, by = p1[1] + (p2[1] - p1[1]) / d2 * r;
      s += ' L' + f1(ax) + ' ' + f1(ay) + ' Q' + f1(p1[0]) + ' ' + f1(p1[1]) + ' ' + f1(bx) + ' ' + f1(by);
    }
    var e = q[q.length - 1];
    return s + ' L' + f1(e[0]) + ' ' + f1(e[1]);
  }
  function rectEl(x, y, w, h, cls, rx) {
    return '<rect x="' + f1(x) + '" y="' + f1(y) + '" width="' + f1(w) + '" height="' + f1(h) + '" rx="' + (rx == null ? 4 : rx) + '" class="' + cls + '"/>';
  }
  function txt(x, y, cls, s, anchor, extra) {
    return '<text x="' + f1(x) + '" y="' + f1(y) + '" class="' + cls + '" text-anchor="' + (anchor || 'middle') + '"' + (extra || '') + '>' + s + '</text>';
  }
  function pathEl(d, cls, extra) { return '<path d="' + d + '" class="' + cls + '"' + (extra || '') + '/>'; }
  function lineEl2(x1, y1, x2, y2, cls) {
    return '<line x1="' + f1(x1) + '" y1="' + f1(y1) + '" x2="' + f1(x2) + '" y2="' + f1(y2) + '" class="' + cls + '"/>';
  }
  function top(c) { return c.y - c.h / 2; }
  function bot(c) { return c.y + c.h / 2; }
  /* where a T3 hand-off leaves/enters a card: under it on wide screens, above it on phones */
  function edge(c) { return G.side > 0 ? bot(c) : top(c); }
  function ledTop() { return G.t1y - G.lh / 2; }

  function build() {
    G = layout(stage.clientWidth < BP);
    stage.classList.toggle('is-v', G.v);
    var V = G.v, C = G.cards, CH = C['attack-chain'], EX = C['exploit-gen'], o = G.off, R = {}, h = '', i, j;
    var chips = G.chips, n = chips.length;
    prio = []; for (i = 0; i < n; i++) prio.push(0);

    /* ---- routes the packets travel on ---- */
    var orch = C.orchestrator;
    if (!V) {
      R.disp0 = ortho([[orch.x, bot(orch)], [G.rail, G.t1y], [G.t1x0, G.t1y]]);
      R.disp1 = ortho([[C['bug-bounty'].x, bot(orch)], [C['bug-bounty'].x, G.mbus], [G.rail, G.mbus], [G.rail, G.t1y], [G.t1x0, G.t1y]]);
      R.disp2 = ortho([[C['ctf-solver'].x, bot(orch)], [C['ctf-solver'].x, G.mbus], [G.rail, G.mbus], [G.rail, G.t1y], [G.t1x0, G.t1y]]);
    } else {
      R.disp0 = ortho([[orch.x - orch.w / 2, orch.y], [G.rail, orch.y], [G.rail, G.t1y], [G.t1x0, G.t1y]]);
    }
    R.t1 = ortho([[G.t1x0, G.t1y], [G.led - G.lw / 2 - 2, G.t1y]]);
    for (i = 0; i < n; i++) {
      var k = chips[i];
      R['ctx' + i] = ortho([[G.led, ledTop()], [G.led, G.busA], [k.x, G.busA], [k.x, k.y + G.kh / 2]]);
      R['rev' + i] = ortho([[k.x, k.y - G.kh / 2], [k.x, G.rev.y]]);
      R['up' + i] = ortho([[k.x, G.rev.y], [k.x, G.busUp], [CH.x - o, G.busUp], [CH.x - o, bot(CH)]]);
      for (j = 0; j < 2; j++) {
        var K = C[CAPS[j]];
        R['dn' + j + '_' + i] = ortho([[K.x, bot(K)], [K.x, G.busDn], [k.x + 6, G.busDn], [k.x + 6, k.y - G.kh / 2]]);
      }
    }
    R.c2e = ortho([[CH.x + o, edge(CH)], [CH.x + o, G.c2eY], [EX.x - o, G.c2eY], [EX.x - o, edge(EX)]]);
    R.e2r = ortho([[EX.x + o, edge(EX)], [EX.x + o, G.e2rY], [G.rep.x, G.e2rY], [G.rep.x, G.rep.y + G.rep.h / 2]]);

    svg.setAttribute('viewBox', '0 0 ' + G.W + ' ' + G.H);
    svg.style.aspectRatio = G.W + ' / ' + G.H;

    h += '<defs><marker id="tr-a" viewBox="0 0 8 8" refX="5" refY="4" markerWidth="7" markerHeight="7" orient="auto"><path d="M0 .5 7 4 0 7.5z" class="fl-arrow"/></marker></defs>';

    /* ---- tier bands ---- */
    G.bands.forEach(function (b) {
      h += rectEl(G.bx0, b.y0, G.bx1 - G.bx0, b.y1 - b.y0, 'tr-band', V ? 10 : 14);
      h += rectEl(G.bx0, b.y0 + (V ? 12 : 16), 3, b.y1 - b.y0 - (V ? 24 : 32), 'tr-accent t' + b.t, 1.5);
    });
    var names = { 3: ['Red team', 'mission + capability'], 2: ['Vuln categories', 'executor + reviewer'], 1: ['Global recon', 'once · in order'] };
    G.bands.forEach(function (b) {
      var nm = names[b.t];
      if (!V) {
        var cy = (b.y0 + b.y1) / 2;
        h += txt(44, cy - 20, 'tr-tier', 'TIER ' + b.t, 'start') + txt(44, cy + 4, 'tr-name', nm[0], 'start') + txt(44, cy + 24, 'fl-s', nm[1], 'start');
        h += lineEl2(220, b.y0 + 18, 220, b.y1 - 18, 'tr-div');
      } else {
        var hy = b.y0 + 24;
        h += txt(30, hy, 'tr-tier', 'TIER ' + b.t, 'start') + txt(96, hy, 'fl-t', nm[0], 'start');
        if (b.t !== 3) h += txt(G.bx1 - 10, hy, 'fl-s', b.t === 2 ? '&lt;class&gt;-verify each' : nm[1], 'end');
      }
    });

    /* ---- contract buses + traces (behind everything else) ---- */
    var xs = chips.map(function (c) { return c.x; });
    var xmin = Math.min.apply(null, xs), xmax = Math.max.apply(null, xs);
    h += lineEl2(xmin, G.busA, G.led, G.busA, 'tr-bus');
    h += lineEl2(xmin, G.busUp, Math.max(xmax, CH.x - o), G.busUp, 'tr-bus');
    h += lineEl2(Math.min(xmin + 6, C['cve-intel'].x), G.busDn, Math.max(xmax + 6, C['param-opt'].x), G.busDn, 'tr-bus dn');
    chips.forEach(function (c) { h += lineEl2(c.x, G.busA, c.x, G.busUp, 'tr-trace'); });
    h += lineEl2(G.led, ledTop(), G.led, G.busA, 'tr-trace');
    h += lineEl2(CH.x - o, G.busUp, CH.x - o, bot(CH), 'tr-trace');
    h += lineEl2(C['cve-intel'].x, bot(C['cve-intel']), C['cve-intel'].x, G.busDn, 'tr-trace dn');
    h += lineEl2(C['param-opt'].x, bot(C['param-opt']), C['param-opt'].x, G.busDn, 'tr-trace dn');
    if (!V) {
      h += txt(44, G.busUp - 8, 'fl-l', 'finding.schema.json', 'start') + txt(44, G.busUp + 9, 'fl-s', 'accepted findings &uarr;', 'start');
      h += txt(44, G.busA - 4, 'fl-l', '&lt;class&gt;_context.json', 'start') + txt(44, G.busA + 13, 'fl-s', 'typed surface &uarr;', 'start');
    } else {
      h += txt(G.bx1 - 10, G.busDn - 12, 'fl-l', 'findings &uarr;', 'end');
      h += txt(30, G.busA + 16, 'fl-l', 'context &uarr;', 'start');
    }

    /* ---- Tier 1 track + Tier 3 hand-offs ---- */
    h += pathEl(R.t1, 'fl-track-glow') + pathEl(R.t1, 'fl-track');
    h += pathEl(R.c2e, 'fl-track-glow') + pathEl(R.c2e, 'fl-track');
    h += pathEl(R.e2r, 'fl-track-glow') + pathEl(R.e2r, 'fl-track');

    /* ---- the orchestration rail: Tier 3 dispatches the tiers below ---- */
    if (!V) {
      h += pathEl(ortho([[orch.x, bot(orch)], [G.rail, G.t1y], [G.t1x0 - 6, G.t1y]]), 'fl-loop', ' marker-end="url(#tr-a)"');
      h += pathEl(ortho([[C['ctf-solver'].x, bot(orch)], [C['ctf-solver'].x, G.mbus], [G.rail + 1, G.mbus]]), 'fl-loop');
      h += lineEl2(C['bug-bounty'].x, bot(orch), C['bug-bounty'].x, G.mbus - G.r, 'fl-loop');
      h += txt(G.rail + 12, G.busDn - 6, 'fl-l', 'dispatch &darr;', 'start');
    } else {
      h += pathEl(ortho([[orch.x - orch.w / 2, orch.y], [G.rail, orch.y], [G.rail, G.t1y], [G.t1x0 - 6, G.t1y]]), 'fl-loop', ' marker-end="url(#tr-a)"');
    }

    /* ---- Tier 2: reviewer rail + executor chips ---- */
    h += rectEl(G.rev.x0, G.rev.y - 7, G.rev.x1 - G.rev.x0, 14, 'fl-rev-glow', 7) + rectEl(G.rev.x0, G.rev.y - 1.5, G.rev.x1 - G.rev.x0, 3, 'fl-rev', 1.5);
    if (!V) {
      h += '<text x="' + G.rev.x0 + '" y="' + (G.rev.y - 12) + '" text-anchor="start"><tspan class="fl-k">&lt;class&gt;-verify</tspan>' +
           '<tspan class="fl-s" dx="10">one independent reviewer per executor · fresh context</tspan></text>';
    }
    chips.forEach(function (c, i2) {
      h += rectEl(c.x - G.kw / 2, c.y - G.kh / 2, G.kw, G.kh, 'fl-chip', 6) + txt(c.x, c.y + 4, 'fl-chip-t', CLASSES[i2].id);
    });
    var lastBand = G.bands[1];
    h += txt(G.bx1 - (V ? 10 : 24), lastBand.y1 - (V ? 12 : 14), 'fl-l', G.more, 'end');

    /* ---- Tier 1: recon stations + surface ledger ---- */
    G.st.forEach(function (x, si) {
      h += '<circle cx="' + x + '" cy="' + G.t1y + '" r="' + G.sr + '" class="fl-node"/>' +
           '<circle cx="' + x + '" cy="' + G.t1y + '" r="' + (G.sr * 0.6).toFixed(1) + '" class="fl-ring"/>' +
           '<circle cx="' + x + '" cy="' + G.t1y + '" r="' + (V ? 2 : 2.5) + '" fill="#ff5a52"/>';
      if (!V) h += txt(x, G.t1y + G.sr + 20, 'fl-t', STATIONS[si][0]) + txt(x, G.t1y + G.sr + 36, 'fl-s', STATIONS[si][1]);
      else h += txt(x, G.t1y + G.sr + 18, 'fl-s', STATIONS[si][2]);
    });
    var lx = G.led - G.lw / 2, ly = G.t1y - G.lh / 2;
    h += rectEl(lx + 5, ly - 5, G.lw, G.lh, 'tr-sheet back', 4) + rectEl(lx, ly, G.lw, G.lh, 'tr-sheet', 4);
    h += lineEl2(lx + 7, ly + 9, lx + G.lw - 7, ly + 9, 'fl-doc-line red') + lineEl2(lx + 7, ly + 15, lx + G.lw - 11, ly + 15, 'fl-doc-line');
    h += txt(G.led, ly + G.lh - (V ? 9 : 11), 'tr-count', ('000' + ledN).slice(-4));
    if (!V) h += txt(G.led, G.t1y + G.lh / 2 + 18, 'fl-t', 'Surface ledger') + txt(G.led, G.t1y + G.lh / 2 + 34, 'fl-s', 'endpoints · params');
    else h += txt(G.led, G.t1y + G.sr + 18, 'fl-s', 'ledger');

    /* ---- Tier 3: missions, capabilities, report ---- */
    Object.keys(C).forEach(function (id) {
      var c = C[id];
      h += rectEl(c.x - c.w / 2, c.y - c.h / 2, c.w, c.h, 'tr-card' + (c.ms ? ' ms' : ''), 8) + txt(c.x, c.y + 4, 'fl-chip-t', id);
    });
    var rp = G.rep;
    h += rectEl(rp.x - rp.w / 2, rp.y - rp.h / 2, rp.w, rp.h, 'fl-doc', 4);
    var dl = V ? [[-8, 3, ' red'], [-2, 7, ''], [4, 7, ''], [10, 4, '']] : [[-10, 4, ' red'], [-3, 10, ''], [4, 10, ''], [11, 6, '']];
    dl.forEach(function (l) {
      h += lineEl2(rp.x - (V ? 6 : 10), rp.y + l[0], rp.x + l[1], rp.y + l[0], 'fl-doc-line' + l[2]);
    });
    if (!V) {
      h += txt(C['bug-bounty'].x, 62, 'fl-l', 'missions') + txt((C['cve-intel'].x + C['param-opt'].x) / 2, 62, 'fl-l', 'capabilities');
      h += txt((CH.x + EX.x) / 2, 62, 'fl-l', 'chain → PoC') + txt(rp.x, 62, 'fl-l', 'report');
    }

    /* invisible routes */
    for (var key in R) h += '<path data-r="' + key + '" d="' + R[key] + '" fill="none" stroke="none"/>';

    svg.innerHTML = h;
    P = {};
    Array.prototype.forEach.call(svg.querySelectorAll('[data-r]'), function (el) {
      P[el.getAttribute('data-r')] = { el: el, len: el.getTotalLength() };
    });
    countEl = svg.querySelector('.tr-count');
    packets = []; flashes = []; badges = []; logQ = []; queue = []; legs = [];
    T = 0; dispT = 0; capT = 2; missionT = 11; active = 0; idN = 40; reconI = 0; capI = 0; ledN = 96;
    if (countEl) countEl.textContent = '0096';
  }

  function size() {
    var sr = svg.getBoundingClientRect(), st = stage.getBoundingClientRect();
    if (!sr.width) return;
    DPR = Math.min(window.devicePixelRatio || 1, 2);
    SC = sr.width / G.W;
    cv.style.left = (sr.left - st.left) + 'px'; cv.style.top = (sr.top - st.top) + 'px';
    cv.style.width = sr.width + 'px'; cv.style.height = sr.height + 'px';
    cv.width = Math.round(sr.width * DPR); cv.height = Math.round(sr.height * DPR);
    ctx.setTransform(DPR * SC, 0, 0, DPR * SC, 0, 0);
    svg.style.setProperty('--fz', G.v ? 1 : Math.min(1.15, Math.max(1, 0.95 / SC)).toFixed(3));
  }

  /* ---- simulation ---- */
  function log(html) { if (quiet) return; logQ.push(html); if (logQ.length > 3) logQ.shift(); }
  function flash(kind, a, d) { flashes.push({ kind: kind, a: a, t: 0, d: d || 0.6 }); }
  function badge(i, ok) {
    badges = badges.filter(function (b) { return b.i !== i; });
    badges.push({ i: i, ok: ok, t: 0 });
    while (badges.length > (G.v ? 1 : 2)) badges.shift();
  }
  function later(t, fn) { queue.push({ t: t, fn: fn }); }

  function newPacket(seg, color, extra) {
    var pt = P[seg].el.getPointAtLength(0);
    var p = { seg: seg, s: 0, x: pt.x, y: pt.y, lx: pt.x, color: color, hold: 0, phase: '', trail: [], dead: 0, gone: false };
    if (extra) for (var k in extra) p[k] = extra[k];
    packets.push(p); return p;
  }
  function go(p, seg) { p.seg = seg; p.s = 0; var pt = P[seg].el.getPointAtLength(0); p.lx = pt.x; }

  function pickChip() {
    var n = G.chips.length, hot = [], i;
    for (i = 0; i < n; i++) if (prio[i] > 0) hot.push(i);
    if (hot.length && Math.random() < 0.5) return hot[(Math.random() * hot.length) | 0];
    return (Math.random() * n) | 0;
  }
  function probe() { if (packets.length < 28) newPacket('t1', 'probe'); }

  function cross(p) {
    if (p.seg !== 't1') return;
    for (var i = 0; i < G.st.length; i++) if (p.lx < G.st[i] && p.x >= G.st[i]) flash('station', i, 0.55);
    p.lx = p.x;
  }

  function arrive(p) {
    var s = p.seg, i = p.chip, cl = CLASSES[i];
    if (s.indexOf('disp') === 0) {
      p.color = 'probe'; go(p, 't1'); later(0.32, probe);
      if (Math.random() < 0.5) later(0.64, probe);
    } else if (s === 't1') {
      ledN += 3 + ((Math.random() * 14) | 0); if (countEl) countEl.textContent = ('000' + ledN).slice(-4);
      flash('ledger', 0, 0.6);
      if (Math.random() < 0.3) log(RECON[reconI++ % RECON.length]);
      p.chip = pickChip(); p.color = 'art'; go(p, 'ctx' + p.chip);
    } else if (s.indexOf('ctx') === 0) {
      flash('chip', i, 0.7); p.hold = rnd(0.55, 0.95); p.phase = 'hunt'; p.color = 'probe';
      if (Math.random() < 0.22) log('<b>' + cl.ag + '</b> hunting <span class="dim">' + cl.at + '</span>');
    } else if (s.indexOf('rev') === 0) {
      p.hold = 0.42; p.phase = 'review'; flash('rail', i, 0.7);
    } else if (s.indexOf('up') === 0) {
      flash('card', 'attack-chain', 0.6);
      if (legs.indexOf(cl.id) < 0) legs.push(cl.id);
      if (legs.length >= 3) {
        var chain = legs.slice(0, 3); legs = [];
        flash('compose', 0, 0.9);
        log('<b>attack-chain-discovery</b> <b class="ok">CHAIN</b> ' + chain.join(' &rarr; ') + ' <span class="dim">· every leg reviewer-accepted</span>');
        later(0.25, function () { if (P.c2e) newPacket('c2e', 'chain', { legs: chain }); });
      }
      go(p, 'c2e');
    } else if (s === 'c2e') {
      flash('card', 'exploit-gen', 0.55); p.hold = p.color === 'chain' ? 0.5 : 0.22; p.phase = 'poc';
    } else if (s === 'e2r') {
      flash('report', 0, 0.6);
      if (p.color === 'chain') log('<b>reporting</b> kill chain added <span class="dim">· built from accepted findings only</span>');
      p.gone = true;
    } else if (s.indexOf('dn') === 0) {
      prio[i] = 6; flash('chip', i, 0.8); p.gone = true;
    }
  }

  function resolve(p) {
    var cl = CLASSES[p.chip];
    if (p.phase === 'hunt') { go(p, 'rev' + p.chip); return; }
    if (p.phase === 'poc') {
      if (p.color === 'chain') log('<b>exploit-generator</b> benign PoC for the chain <span class="dim">· approval-gated, cleaned up</span>');
      else if (Math.random() < 0.25) log('<b>exploit-generator</b> benign PoC &middot; ' + p.fid + ' <span class="dim">· approval-gated</span>');
      go(p, 'e2r'); return;
    }
    /* review */
    if (Math.random() < (prio[p.chip] > 0 ? 0.74 : 0.5)) {
      p.color = 'ok'; p.fid = 'RS-2026-' + pad3(++idN); badge(p.chip, true);
      log('<b>' + cl.rev + '</b> <b class="ok">ACCEPTED</b> ' + p.fid + ' <span class="dim">· ' + cl.ok + '</span>');
      go(p, 'up' + p.chip);
    } else {
      p.dead = 1e-4; p.color = 'no'; badge(p.chip, false);
      log('<b>' + cl.rev + '</b> <b class="no">REJECTED</b> <span class="dim">· ' + cl.no + '</span>');
    }
  }

  function step(dt) {
    T += dt;
    var i, n = G.chips.length;
    if ((dispT -= dt) <= 0) {
      if (packets.length < 24) newPacket('disp' + (G.v ? 0 : active), 'disp');
      dispT = rnd(1.0, 1.5);
    }
    if ((capT -= dt) <= 0) {
      var k = capI++ % 2, ci = (Math.random() * n) | 0, cl = CLASSES[ci];
      if (packets.length < 30) newPacket('dn' + k + '_' + ci, k ? 'param' : 'cve', { chip: ci });
      log(k ? '<b>parameter-optimization</b> WAF model updated <span class="dim">· tuned payloads &rarr;</span> <b>' + cl.id + '</b>'
            : '<b>cve-intelligence</b> reachable CVE in the detected stack <span class="dim">· prioritise</span> <b>' + cl.id + '</b>');
      capT = rnd(3.4, 4.8);
    }
    if (!G.v && (missionT -= dt) <= 0) {
      active = (active + 1) % 3; flash('card', MISSIONS[active].id, 0.9); log(MISSIONS[active].log); missionT = 11;
    }
    for (i = queue.length - 1; i >= 0; i--) if ((queue[i].t -= dt) <= 0) { var fn = queue[i].fn; queue.splice(i, 1); fn(); }
    for (i = 0; i < n; i++) if (prio[i] > 0) prio[i] -= dt;

    for (i = packets.length - 1; i >= 0; i--) {
      var p = packets[i];
      if (p.dead) { p.dead += dt; p.y += 16 * dt; if (p.dead > 0.9) packets.splice(i, 1); continue; }
      if (p.hold > 0) { p.hold -= dt; if (p.hold <= 0) resolve(p); }
      else {
        p.s += G.speed * dt;
        var seg = P[p.seg], pt = seg.el.getPointAtLength(Math.min(p.s, seg.len));
        p.x = pt.x; p.y = pt.y;
        cross(p);
        if (p.s >= seg.len) arrive(p);
      }
      p.trail.push(p.x, p.y); if (p.trail.length > 32) p.trail.splice(0, 2);
      if (p.gone) packets.splice(i, 1);
    }
    for (i = flashes.length - 1; i >= 0; i--) if ((flashes[i].t += dt) > flashes[i].d) flashes.splice(i, 1);
    for (i = badges.length - 1; i >= 0; i--) if ((badges[i].t += dt) > 1.25) badges.splice(i, 1);
    logT -= dt;
    if (logT <= 0 && logQ.length && lineEl) { lineEl.innerHTML = logQ.shift(); logT = 1.7; }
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
  function cardPath(c, grow) { rr(c.x - c.w / 2 - grow, c.y - c.h / 2 - grow, c.w + grow * 2, c.h + grow * 2, 8 + grow * 0.3); }
  function chipPath(i, grow) { var c = G.chips[i]; rr(c.x - G.kw / 2 - grow, c.y - G.kh / 2 - grow, G.kw + grow * 2, G.kh + grow * 2, 6 + grow * 0.3); }
  function legPos(k) {
    var CH = G.cards['attack-chain'];
    return G.v ? [CH.x + 2 + k * 10, bot(CH) + 6] : [CH.x - 12 + k * 12, top(CH)];
  }

  function ambient() {
    /* recon radar sweep on the first station */
    var x0 = G.st[0], y0 = G.t1y, rad = G.sr * 0.6 + 1.5, a0 = T * 2.4, k;
    ctx.lineWidth = 1.4;
    for (k = 0; k < 10; k++) {
      var a = a0 - k * 0.12;
      ctx.strokeStyle = 'rgba(255,90,82,' + ((1 - k / 10) * 0.6).toFixed(3) + ')';
      ctx.beginPath(); ctx.moveTo(x0, y0); ctx.lineTo(x0 + Math.cos(a) * rad, y0 + Math.sin(a) * rad); ctx.stroke();
    }
    /* reviewer scanner sliding along the rail */
    var mid = (G.rev.x0 + G.rev.x1) / 2, half = (G.rev.x1 - G.rev.x0) / 2 - 16;
    var sx = mid + Math.sin(T * 0.9) * half;
    glow('rgba(255,255,255,.95)', 14); ctx.fillStyle = 'rgba(255,255,255,.95)';
    ctx.fillRect(sx - 13, G.rev.y - 3, 26, 6); noGlow();
    /* active mission: a slow red heartbeat */
    var m = G.cards[MISSIONS[G.v ? 0 : active].id], hb = 0.45 + 0.35 * Math.sin(T * 3);
    glow('rgba(255,50,40,' + hb.toFixed(3) + ')', 14); ctx.lineWidth = 1.3;
    ctx.strokeStyle = 'rgba(255,90,82,' + (0.55 + hb * 0.4).toFixed(3) + ')'; cardPath(m, 0); ctx.stroke(); noGlow();
    /* prioritised chips */
    for (k = 0; k < G.chips.length; k++) {
      if (prio[k] <= 0) continue;
      var f = Math.min(1, prio[k] / 0.6), pu = 0.6 + 0.4 * Math.sin(T * 5 + k);
      ctx.setLineDash([3, 3]); ctx.lineDashOffset = -T * 14; ctx.lineWidth = 1.2;
      glow('rgba(255,50,40,.9)', 10);
      ctx.strokeStyle = 'rgba(255,90,82,' + (f * pu).toFixed(3) + ')'; chipPath(k, 3.5); ctx.stroke();
      ctx.setLineDash([]); noGlow();
    }
    /* collected chain legs on attack-chain */
    var ps = G.v ? 6 : 7;
    for (k = 0; k < 3; k++) {
      var lp = legPos(k), on = k < legs.length;
      ctx.fillStyle = '#111114'; ctx.fillRect(lp[0] - ps / 2, lp[1] - ps / 2, ps, ps);
      if (on) { glow('rgba(255,255,255,1)', 10); ctx.fillStyle = '#fff'; ctx.fillRect(lp[0] - ps / 2, lp[1] - ps / 2, ps, ps); noGlow(); }
      else { ctx.strokeStyle = 'rgba(255,255,255,.4)'; ctx.lineWidth = 1; ctx.strokeRect(lp[0] - ps / 2 + 0.5, lp[1] - ps / 2 + 0.5, ps - 1, ps - 1); }
    }
  }

  function drawFlash(f) {
    var k = 1 - f.t / f.d, c, rad;
    if (f.kind === 'station') {
      rad = G.sr + 4 + 18 * (f.t / f.d);
      ctx.lineWidth = 1.2; ctx.strokeStyle = 'rgba(255,90,82,' + (0.75 * k).toFixed(3) + ')';
      ctx.beginPath(); ctx.arc(G.st[f.a], G.t1y, rad, 0, Math.PI * 2); ctx.stroke();
    } else if (f.kind === 'ledger') {
      var g = 4 + 14 * (f.t / f.d);
      ctx.lineWidth = 1.2; ctx.strokeStyle = 'rgba(255,255,255,' + (0.7 * k).toFixed(3) + ')';
      rr(G.led - G.lw / 2 - g, G.t1y - G.lh / 2 - g, G.lw + g * 2, G.lh + g * 2, 4 + g * 0.3); ctx.stroke();
    } else if (f.kind === 'chip') {
      chipPath(f.a, 0);
      ctx.fillStyle = 'rgba(236,42,42,' + (0.24 * k).toFixed(3) + ')'; ctx.fill();
      glow('rgba(255,60,50,.9)', 14); ctx.lineWidth = 1.4;
      ctx.strokeStyle = 'rgba(255,90,82,' + k.toFixed(3) + ')'; ctx.stroke(); noGlow();
    } else if (f.kind === 'rail') {
      c = G.chips[f.a];
      glow('rgba(255,255,255,1)', 22); ctx.fillStyle = 'rgba(255,255,255,' + k.toFixed(3) + ')';
      ctx.fillRect(c.x - 20, G.rev.y - 3.5, 40, 7); noGlow();
    } else if (f.kind === 'card') {
      c = G.cards[f.a]; var gr = 2 + 10 * (f.t / f.d);
      ctx.lineWidth = 1.2; ctx.strokeStyle = 'rgba(255,255,255,' + (0.75 * k).toFixed(3) + ')';
      cardPath(c, gr); ctx.stroke();
      cardPath(c, 0); ctx.fillStyle = 'rgba(255,255,255,' + (0.06 * k).toFixed(3) + ')'; ctx.fill();
    } else if (f.kind === 'compose') {
      /* link the three legs, then burst */
      var a = legPos(0), b = legPos(2);
      glow('rgba(255,255,255,1)', 16); ctx.strokeStyle = 'rgba(255,255,255,' + k.toFixed(3) + ')'; ctx.lineWidth = 2;
      ctx.beginPath(); ctx.moveTo(a[0], a[1]); ctx.lineTo(b[0], b[1]); ctx.stroke(); noGlow();
      c = G.cards['attack-chain']; var gc = 2 + 16 * (f.t / f.d);
      ctx.lineWidth = 1.4; ctx.strokeStyle = 'rgba(255,90,82,' + (0.9 * k).toFixed(3) + ')'; cardPath(c, gc); ctx.stroke();
    } else if (f.kind === 'report') {
      var rp = G.rep, gg = 3 + 14 * (f.t / f.d);
      ctx.lineWidth = 1.2; ctx.strokeStyle = 'rgba(255,255,255,' + (0.75 * k).toFixed(3) + ')';
      rr(rp.x - rp.w / 2 - gg, rp.y - rp.h / 2 - gg, rp.w + gg * 2, rp.h + gg * 2, 4 + gg * 0.3); ctx.stroke();
    }
  }

  var TRAIL = { probe: '255,60,50', ok: '255,255,255', chain: '255,255,255', art: '255,90,82', disp: '255,255,255', cve: '255,90,82', param: '255,255,255' };
  function drawPacket(p) {
    var tr = p.trail, n = tr.length, i, s = G.ps;
    if (p.dead) {
      var kd = Math.max(0, 1 - p.dead / 0.9);
      ctx.strokeStyle = 'rgba(255,90,82,' + kd.toFixed(3) + ')'; ctx.lineWidth = 1.6;
      ctx.beginPath(); ctx.moveTo(p.x - 4, p.y - 4); ctx.lineTo(p.x + 4, p.y + 4);
      ctx.moveTo(p.x + 4, p.y - 4); ctx.lineTo(p.x - 4, p.y + 4); ctx.stroke();
      return;
    }
    var rgb = TRAIL[p.color] || TRAIL.probe, faint = p.color === 'art' || p.color === 'disp' || p.color === 'cve' || p.color === 'param';
    ctx.lineWidth = faint ? 1.6 : 2.4; ctx.lineCap = 'round';
    for (i = 2; i < n; i += 2) {
      var a = Math.pow(i / n, 1.4) * (faint ? 0.45 : 0.7);
      ctx.strokeStyle = 'rgba(' + rgb + ',' + a.toFixed(3) + ')';
      ctx.beginPath(); ctx.moveTo(tr[i - 2], tr[i - 1]); ctx.lineTo(tr[i], tr[i + 1]); ctx.stroke();
    }
    var sz = p.hold > 0 ? s + 1 + Math.sin(T * 24) * 1.4 : s;
    if (p.color === 'probe' || p.color === 'ok') {
      var white = p.color === 'ok';
      glow(white ? 'rgba(255,255,255,1)' : 'rgba(255,50,40,1)', 16);
      ctx.fillStyle = white ? '#ffffff' : '#ff5046';
      rr(p.x - sz / 2, p.y - sz / 2, sz, sz, 1.5); ctx.fill(); ctx.fill(); noGlow();
    } else if (p.color === 'chain') {
      var cs = s + 4;
      glow('rgba(255,255,255,1)', 20); ctx.fillStyle = '#fff';
      rr(p.x - cs / 2, p.y - cs / 2, cs, cs, 2); ctx.fill(); noGlow();
      ctx.fillStyle = '#ec2a2a'; ctx.fillRect(p.x - 2, p.y - 2, 4, 4);
    } else if (p.color === 'art') {
      glow('rgba(255,50,40,.9)', 10); ctx.strokeStyle = '#ff5a52'; ctx.lineWidth = 1.5;
      ctx.strokeRect(p.x - s / 2 + 0.5, p.y - s / 2 + 0.5, s - 1, s - 1); noGlow();
    } else {
      /* orchestration pulses: hollow diamonds (dispatch / param-opt white, cve-intel red) */
      var red = p.color === 'cve', dd = s * 0.78;
      glow(red ? 'rgba(255,50,40,.95)' : 'rgba(255,255,255,.9)', 12);
      ctx.strokeStyle = red ? '#ff5a52' : '#ffffff'; ctx.lineWidth = 1.5;
      ctx.beginPath(); ctx.moveTo(p.x, p.y - dd); ctx.lineTo(p.x + dd, p.y); ctx.lineTo(p.x, p.y + dd); ctx.lineTo(p.x - dd, p.y); ctx.closePath(); ctx.stroke(); noGlow();
    }
  }

  function drawBadge(b) {
    var t = b.t, k = t < 0.12 ? t / 0.12 : t > 0.95 ? Math.max(0, 1 - (t - 0.95) / 0.3) : 1;
    var label = b.ok ? 'ACCEPTED' : 'REJECTED';
    ctx.font = '600 ' + G.bf + 'px "Geist Mono", ui-monospace, monospace';
    var w = ctx.measureText(label).width + 14, h = G.v ? 15 : 17, c = G.chips[b.i];
    var x = Math.min(Math.max(c.x - w / 2, G.bx0 + 4), G.bx1 - w - 4), y = G.rev.y - h - 8;
    ctx.globalAlpha = k;
    rr(x, y, w, h, h / 2);
    if (b.ok) { ctx.fillStyle = '#f4f4f5'; ctx.fill(); ctx.fillStyle = '#0b0b0c'; }
    else { ctx.fillStyle = 'rgba(38,10,10,.96)'; ctx.fill(); ctx.strokeStyle = 'rgba(255,90,82,.8)'; ctx.lineWidth = 1; ctx.stroke(); ctx.fillStyle = '#ff5a52'; }
    ctx.textAlign = 'center'; ctx.textBaseline = 'middle';
    ctx.fillText(label, x + w / 2, y + h / 2 + 0.5);
    if (!b.ok) ctx.fillRect(x + 7, y + h / 2, w - 14, 1);
    ctx.globalAlpha = 1;
  }

  function draw() {
    ctx.clearRect(-20, -20, G.W + 40, G.H + 40);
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
    build(); size(); warm(reduce ? 14 : 12);
    if (reduce && lineEl) lineEl.innerHTML = '<b>attack-chain-discovery</b> <b class="ok">CHAIN</b> ssrf &rarr; idor &rarr; jwt <span class="dim">· every leg reviewer-accepted</span>';
    draw();
  }
  init();

  var vertical = G.v, rt;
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
