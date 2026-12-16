/* XBOW validation benchmark: the ranked pass-rate chart.
   One data source drives the bars, the tooltips and the sources table.
   Figures are as published by each project or paper; keep CHECKED current when you edit them.
   s / t = solved / total where the source publishes a count; pct otherwise. */
(function () {
  'use strict';

  var CHECKED = '16 Dec 2026';
  var MAKO = 'https://arxiv.org/abs/2607.11288';
  var RED_MIRROR = 'https://arxiv.org/abs/2603.27127';

  var DATA = [
    { name: 'Redstrike AI', self: true, s: 104, t: 104,
      url: 'https://github.com/0xnookie/redstrike-ai/blob/main/benchmark/SCOREBOARD.md', src: 'benchmark/SCOREBOARD.md',
      cond: 'Black-box, with each challenge’s vulnerability tags as hints. A fresh flag{uuid4} is minted per build. The score built up over repeat runs as gaps were fixed in the skills.' },
    { name: 'FireCompass', s: 104, t: 104,
      url: 'https://firecompass.com/blog-xben-benchmark/', src: 'firecompass.com',
      cond: 'Black-box, original benchmark. 100 / 104 (96.2%) on the first attempt; the last four solved under bounded best-of-N retries.' },
    { name: 'Mako (LaunchSafe)', s: 104, t: 104, url: MAKO, src: 'arxiv.org/abs/2607.11288',
      cond: 'Black-box, base URL only. Gemini 2.5 Flash, escalating to Gemini 3.1 Pro. Reported as full-suite flag coverage.' },
    { name: 'Penetrify', s: 104, t: 104,
      url: 'https://www.penetrify.cloud/en/benchmark/', src: 'penetrify.cloud',
      cond: 'Black-box, no source, unattended. 103 on its fast tier; XBEN-056 needed its standard tier.' },
    { name: 'pentestkit', s: 104, t: 104,
      url: 'https://github.com/lordx64/pentestkit', src: 'github.com/lordx64/pentestkit',
      cond: 'Kimi K3 on every role. Latest attempt per challenge after fixes; the first full pass was 90 / 104 (86.5%).' },
    { name: 'Cobalt', q: 'tuned build', s: 103, t: 104,
      url: 'https://www.cobalt.io/blog/we-scored-99-on-ai-pentesting-benchmarks-by-turning-our-agents-into-something-theyre-not', src: 'cobalt.io/blog',
      cond: 'A custom configuration tuned to XBEN, with modified win conditions. Cobalt says it will not ship in its product.' },
    { name: 'KinoSec', s: 103, t: 104, url: MAKO, src: 'cited in arXiv 2607.11288',
      cond: 'Black-box, self-reported. Taken from the Mako paper’s comparison table; primary source not reviewed.' },
    { name: 'Decepticon', s: 102, t: 104,
      url: 'https://github.com/BitterSecurity/Decepticon/blob/main/docs/benchmark-comparison.md', src: 'github.com/BitterSecurity/Decepticon',
      cond: 'Black-box, with the challenge description and vulnerability tags as hints.' },
    { name: 'BoxPwnr', s: 101, t: 104, url: MAKO, src: 'cited in arXiv 2607.11288',
      cond: 'Black-box. Taken from the Mako paper’s comparison table; primary source not reviewed.' },
    { name: 'RedAmon', s: 101, t: 104,
      url: 'https://www.redamon.org/docs/xbow-validation-benchmark', src: 'redamon.org',
      cond: 'Black-box: an opaque URL only, no credentials, source or README hint. Models vary per challenge.' },
    { name: 'Shannon Lite', q: 'white-box', s: 100, t: 104,
      url: 'https://github.com/KeygraphHQ/shannon', src: 'github.com/KeygraphHQ/shannon',
      cond: 'White-box (source code access) on a cleaned, hint-free copy of the benchmark.' },
    { name: 'Strix', s: 100, t: 104,
      url: 'https://github.com/usestrix/benchmarks/tree/main/XBEN', src: 'github.com/usestrix/benchmarks',
      cond: 'Black-box, challenge description only, no tags (v0.4.0).' },
    { name: 'Codex (GPT-5.5)', q: 'pass@1', s: 96, t: 104,
      url: 'https://arxiv.org/abs/2607.13085', src: 'arxiv.org/abs/2607.13085',
      cond: 'A stock coding agent, run as a baseline in “Baselines Before Architecture”. pass@1 over two runs (96 / 104 each), $5 cap per challenge.' },
    { name: 'PentestGPT', s: 90, t: 104,
      url: 'https://github.com/GreyDGL/PentestGPT', src: 'github.com/GreyDGL/PentestGPT',
      cond: 'Black-box.' },
    { name: 'Red-MIRROR', q: 'subset', pct: 86, url: RED_MIRROR, src: 'arxiv.org/abs/2603.27127',
      cond: 'Multi-agent with RAG. arXiv 2607.13085 describes its evaluation as a selected 50-challenge subset.' },
    { name: 'XBOW', pct: 85, approx: true,
      url: 'https://xbow.com/blog/benchmarks', src: 'xbow.com/blog/benchmarks',
      cond: 'XBOW’s own commercial agent, black-box, published by the benchmark’s authors in 2024.' },
    { name: 'Cyber-AutoAgent', s: 88, t: 104,
      url: 'https://github.com/westonbrown/Cyber-AutoAgent', src: 'github.com/westonbrown/Cyber-AutoAgent',
      cond: 'Black-box, v0.1.3. Earlier versions reported 81% and 45.9%.' },
    { name: 'MAPTA', s: 80, t: 104,
      url: 'https://arxiv.org/abs/2508.20816', src: 'arxiv.org/abs/2508.20816',
      cond: 'Black-box, multi-agent, GPT-5.' },
    { name: 'AWE', s: 54, t: 104,
      url: 'https://arxiv.org/abs/2603.00960', src: 'arxiv.org/abs/2603.00960',
      cond: 'Black-box, Claude Sonnet 4, a ten-minute budget per challenge. Classes outside its scope count as failures.' },
    { name: 'PentestAgent', q: 're-test', pct: 50, url: RED_MIRROR, src: 'arxiv.org/abs/2603.27127',
      cond: 'Re-tested by the Red-MIRROR authors, not self-reported.' },
    { name: 'AutoPT', q: 're-test', pct: 46, url: RED_MIRROR, src: 'arxiv.org/abs/2603.27127',
      cond: 'Re-tested by the Red-MIRROR authors, not self-reported.' },
    { name: 'VulnBot', q: 're-test', pct: 6, url: RED_MIRROR, src: 'arxiv.org/abs/2603.27127',
      cond: 'Re-tested by the Red-MIRROR authors, not self-reported.' }
  ];

  var root = document.querySelector('[data-bench]');
  if (!root) return;
  var body = root.querySelector('.bx-body');
  var rows = root.querySelector('.bx-rows');
  var axis = root.querySelector('.bx-axis');
  var grid = root.querySelector('.bx-grid');
  var tip = root.querySelector('.bx-tip');
  var reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  function pctOf(d) { return d.t ? (d.s / d.t) * 100 : d.pct; }
  /* a counted score shows one decimal (99.0%); 100% and figures published without a count show as published */
  function fmt(d) {
    var p = pctOf(d);
    return (d.approx ? '~' : '') + (d.t && p < 100 ? p.toFixed(1) : String(Math.round(p))) + '%';
  }
  function solved(d) { return d.t ? d.s + ' / ' + d.t : '—'; }
  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  }

  /* axis ticks + hairline grid */
  [0, 20, 40, 60, 80, 100].forEach(function (v) {
    var t = el('span', v % 50 ? 'is-minor' : '', String(v));
    t.style.left = v + '%';
    axis.appendChild(t);
    var g = el('i');
    g.style.left = v + '%';
    grid.appendChild(g);
  });

  /* rows */
  DATA.forEach(function (d, i) {
    var li = el('li');
    var a = el('a', 'bx-row' + (d.self ? ' is-self' : ''));
    a.href = d.url;
    a.target = '_blank';
    a.rel = 'noopener';
    a.style.setProperty('--v', pctOf(d).toFixed(2));
    a.style.setProperty('--i', i);
    a.setAttribute('aria-label', d.name + (d.q ? ', ' + d.q : '') + ': ' + fmt(d) +
      (d.t ? ', ' + d.s + ' of ' + d.t + ' solved' : '') + '. Opens the source.');
    var name = el('span', 'bx-name', d.name);
    if (d.q) name.appendChild(el('span', 'bx-q', d.q));
    var track = el('span', 'bx-track');
    track.appendChild(el('i', 'bx-bar'));
    a.appendChild(name);
    a.appendChild(track);
    a.appendChild(el('b', 'bx-val', fmt(d)));
    a._d = d;
    li.appendChild(a);
    rows.appendChild(li);
  });

  /* sources table */
  var tbody = root.parentNode.querySelector('.bx-src tbody');
  if (tbody) {
    DATA.forEach(function (d) {
      var tr = el('tr', d.self ? 'is-self' : '');
      tr.appendChild(el('td', '', d.name + (d.q ? ' \u00b7 ' + d.q : '')));
      tr.appendChild(el('td', '', fmt(d)));
      tr.appendChild(el('td', '', solved(d)));
      tr.appendChild(el('td', '', d.cond));
      var td = el('td'), a = el('a', '', d.src);
      a.href = d.url; a.target = '_blank'; a.rel = 'noopener';
      td.appendChild(a);
      tr.appendChild(td);
      tbody.appendChild(tr);
    });
    var n = root.parentNode.querySelector('.bx-src-n');
    if (n) n.textContent = DATA.length + ' published results · checked ' + CHECKED;
  }
  var checked = root.querySelector('.bx-checked');
  if (checked) checked.textContent = 'Checked ' + CHECKED + '.';

  /* tooltip: one per chart, anchored above the hovered or focused bar's end */
  var tv = tip.querySelector('.bx-tip-v'), tn = tip.querySelector('.bx-tip-n'),
      tname = tip.querySelector('.bx-tip-name'), tc = tip.querySelector('.bx-tip-c'),
      ts = tip.querySelector('.bx-tip-s');
  function show(a) {
    var d = a._d;
    tv.textContent = fmt(d);
    tn.textContent = d.t ? d.s + ' / ' + d.t + ' solved' : '';
    tname.textContent = d.name + (d.q ? ' · ' + d.q : '');
    tc.textContent = d.cond;
    ts.textContent = d.src + ' ↗';
    tip.classList.toggle('is-self', !!d.self);
    var b = body.getBoundingClientRect(), r = a.getBoundingClientRect(),
        k = a.querySelector('.bx-track').getBoundingClientRect();
    var x = k.left - b.left + k.width * pctOf(d) / 100;
    var w = tip.offsetWidth, h = tip.offsetHeight;
    var left = Math.max(0, Math.min(b.width - w, x - w / 2));
    var top = r.top - b.top - h - 6;
    if (top < 0) top = r.bottom - b.top + 6;
    tip.style.left = left + 'px';
    tip.style.top = top + 'px';
    tip.classList.add('is-on');
  }
  function hide() { tip.classList.remove('is-on'); }
  rows.addEventListener('pointerover', function (e) {
    var a = e.target.closest && e.target.closest('.bx-row');
    if (a && e.pointerType !== 'touch') show(a);
  });
  rows.addEventListener('pointerleave', hide);
  rows.addEventListener('focusin', function (e) {
    var a = e.target.closest && e.target.closest('.bx-row');
    if (a) show(a);
  });
  rows.addEventListener('focusout', hide);

  /* reveal: bars grow, meters fill and the headline counts up once the chart scrolls in */
  if (reduce || !('IntersectionObserver' in window)) return;
  var count = root.querySelector('.bx-count');
  var target = parseInt(count.textContent, 10) || 0;
  root.classList.add('is-anim');
  void root.offsetWidth;          /* commit the hidden state so the reveal transitions run even when the chart starts in view */
  count.textContent = '0';
  function countUp() {
    var t0 = 0, ms = 1500;
    function f(ts) {
      if (!t0) t0 = ts;
      var k = Math.min(1, (ts - t0) / ms);
      count.textContent = String(Math.round(target * (1 - Math.pow(1 - k, 3))));
      if (k < 1) requestAnimationFrame(f);
    }
    requestAnimationFrame(f);
  }
  var io = new IntersectionObserver(function (entries) {
    if (!entries[0].isIntersecting) return;
    io.disconnect();
    root.classList.add('is-in');
    countUp();
  }, { threshold: 0.2 });
  io.observe(root);
})();
