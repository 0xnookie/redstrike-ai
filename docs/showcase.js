/* Console tour (⌘K palette drives the view switches) + sample-report page fan. */
(function () {
  'use strict';
  var reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  function clamp(x) { return x < 0 ? 0 : x > 1 ? 1 : x; }
  function ease(x) { return x * x * (3 - 2 * x); }

  /* ------------------------------------------------------------ console tour */
  var cx = document.querySelector('[data-cx]');
  if (cx) {
    var tabs = [].slice.call(cx.querySelectorAll('.cx-tab'));
    var imgs = [].slice.call(cx.querySelectorAll('.cx-screen img'));
    var screen = cx.querySelector('.cx-screen');
    var pathEl = cx.querySelector('.cx-path');
    var cap = cx.querySelector('.cx-cap');
    var pal = cx.querySelector('.cx-pal');
    var palQ = cx.querySelector('.cx-pal-q');
    var palList = cx.querySelector('.cx-pal-list');
    var toggle = cx.querySelector('.cx-toggle');
    var keys = document.querySelector('.cxf-keys');
    var wide = window.matchMedia('(min-width: 640px)');

    var CAPS = [
      'KPIs, findings over time, severity breakdown, the two-altitude review, top issues, exposed assets and agent activity.',
      'A live run: the orchestrator dispatching to skills and subagents, results on their way back, the task queue and the narrated dispatch log.',
      'Filter and sort severity-coded findings, with a full write-up drawer for evidence and CVSS.',
      'Kill-chain graphs composed only from accepted findings: entry, pivot, escalation.',
      'A radial mindmap of the coverage map, plus inventory, ports and services, and the rules of engagement.',
      'The executor and independent-reviewer fleet by family and tier, with live status during a run.',
      'Status that follows the run, coverage progress, launch, stop and approvals, scope and metrics.',
      'Executive summary, risk-ordered findings and attack chains, ready to export or print.'
    ];
    var names = tabs.map(function (t) { return t.textContent.trim(); });
    var cur = 0;

    function show(i) {
      cur = i;
      tabs.forEach(function (t, k) {
        var on = k === i;
        t.setAttribute('aria-selected', on ? 'true' : 'false');
        t.tabIndex = on ? 0 : -1;
        t.style.setProperty('--prog', 0);
      });
      imgs.forEach(function (im, k) {
        im.classList.toggle('is-on', k === i);
        if (k === i) im.removeAttribute('aria-hidden'); else im.setAttribute('aria-hidden', 'true');
      });
      screen.setAttribute('aria-labelledby', tabs[i].id);
      pathEl.textContent = imgs[i].getAttribute('data-path');
      cap.innerHTML = '<b>' + names[i] + '</b><span>' + CAPS[i] + '</span>';
      var strip = tabs[i].parentNode;          // keep the active tab in view when the strip scrolls
      if (strip.scrollWidth > strip.clientWidth) {
        strip.scrollTo({ left: tabs[i].offsetLeft - (strip.clientWidth - tabs[i].offsetWidth) / 2, behavior: reduce ? 'auto' : 'smooth' });
      }
    }

    /* palette */
    var typed = null;
    function renderList(q) {
      var hits = [];
      names.forEach(function (n, k) { if (!q || n.toLowerCase().indexOf(q) !== -1) hits.push(k); });
      palList.innerHTML = hits.slice(0, 4).map(function (k, j) {
        return '<li' + (j === 0 ? ' class="is-hit"' : '') + '><b>' + names[k].charAt(0) + '</b>' + names[k] +
          '<em>' + (imgs[k].getAttribute('data-path') || '/') + '</em></li>';
      }).join('');
    }
    function openPal() {
      typed = '';
      palQ.textContent = '';
      renderList('');
      pal.classList.add('is-open');
      if (keys) { keys.classList.add('is-press'); setTimeout(function () { keys.classList.remove('is-press'); }, 260); }
    }
    function closePal() { typed = null; pal.classList.remove('is-open'); }
    function stepPal(ms, target) {                // ms since the palette opened
      var word = tabs[target].getAttribute('data-key');
      var n = Math.max(0, Math.min(word.length, Math.floor((ms - 260) / 85)));
      if (n !== typed.length) {
        typed = word.slice(0, n);
        palQ.textContent = typed;
        renderList(typed);
      }
      if (ms > 1450) {
        var hit = palList.querySelector('.is-hit');
        if (hit) hit.classList.add('is-go');
      }
    }

    /* autoplay timeline */
    var DUR = 6200, OPEN = 4400;
    var playing = !reduce, hovering = false, visible = false;
    var elapsed = 0, last = 0, raf = 0;
    function frame(now) {
      raf = 0;
      if (!playing || hovering || !visible || document.hidden) { last = 0; return; }
      if (last) elapsed += Math.min(100, now - last);
      last = now;
      tabs[cur].style.setProperty('--prog', Math.min(1, elapsed / DUR));
      var next = (cur + 1) % tabs.length;
      if (wide.matches && elapsed >= OPEN) {
        if (typed === null) openPal();
        stepPal(elapsed - OPEN, next);
      }
      if (elapsed >= DUR) { closePal(); elapsed = 0; show(next); }
      raf = requestAnimationFrame(frame);
    }
    function kick() { if (!raf) raf = requestAnimationFrame(frame); }
    function setPlaying(on) {
      playing = on;
      toggle.classList.toggle('is-paused', !on);
      toggle.setAttribute('aria-pressed', String(!on));
      toggle.setAttribute('aria-label', on ? 'Pause the tour' : 'Play the tour');
      if (!on) { closePal(); tabs[cur].style.setProperty('--prog', 0); elapsed = 0; }
      kick();
    }
    show(0);
    setPlaying(playing);

    tabs.forEach(function (t, k) {
      t.addEventListener('click', function () { setPlaying(false); show(k); });
      t.addEventListener('keydown', function (e) {
        var to = e.key === 'ArrowRight' ? cur + 1 : e.key === 'ArrowLeft' ? cur - 1 : e.key === 'Home' ? 0 : e.key === 'End' ? tabs.length - 1 : null;
        if (to === null) return;
        e.preventDefault();
        setPlaying(false);
        show((to + tabs.length) % tabs.length);
        tabs[cur].focus();
      });
    });
    toggle.addEventListener('click', function () { setPlaying(!playing); });
    var win = cx.querySelector('.cx-window');
    win.addEventListener('pointerenter', function (e) { if (e.pointerType === 'mouse') { hovering = true; } });
    win.addEventListener('pointerleave', function () { hovering = false; kick(); });
    document.addEventListener('visibilitychange', kick);
    if ('IntersectionObserver' in window) {
      new IntersectionObserver(function (es) { visible = es[0].isIntersecting; kick(); }, { threshold: .35 }).observe(win);
    } else { visible = true; kick(); }
  }

  /* ------------------------------------------------------------ copy button */
  [].forEach.call(document.querySelectorAll('.cx-copy'), function (b) {
    b.addEventListener('click', function () {
      if (!navigator.clipboard) return;
      navigator.clipboard.writeText(b.getAttribute('data-copy')).then(function () {
        b.textContent = 'Copied';
        setTimeout(function () { b.textContent = 'Copy'; }, 1600);
      });
    });
  });

  /* ------------------------------------------------------------ report fan: list <-> page */
  var fan = document.querySelector('.rp-fan');
  if (fan) {
    var pages = [].slice.call(fan.querySelectorAll('.rp-page'));
    var items = [].slice.call(document.querySelectorAll('.rp-list li'));
    var idx = function (p) { return +p.style.getPropertyValue('--i'); };
    var hot = function (i) {
      pages.forEach(function (p) { p.classList.toggle('is-hot', idx(p) === i); });
      items.forEach(function (li) { li.classList.toggle('is-hot', +li.getAttribute('data-p') === i); });
      fan.classList.toggle('has-hot', i >= 0);
    };
    items.forEach(function (li) {
      li.addEventListener('pointerenter', function () { hot(+li.getAttribute('data-p')); });
      li.addEventListener('pointerleave', function () { hot(-1); });
    });
    pages.forEach(function (p) {
      p.addEventListener('pointerenter', function () { hot(idx(p)); });
      p.addEventListener('pointerleave', function () { hot(-1); });
      p.addEventListener('focus', function () { hot(idx(p)); });
      p.addEventListener('blur', function () { hot(-1); });
    });
  }

  /* ------------------------------------------------------------ scroll-driven tilt + fan */
  if (reduce) return;
  var tilt = document.querySelector('.cx-tilt');
  var stage = document.querySelector('.rp-stage');
  var pending = false;
  function update() {
    pending = false;
    var vh = window.innerHeight;
    if (tilt) {
      var r = tilt.getBoundingClientRect();
      tilt.style.setProperty('--t', ease(clamp((vh - r.top) / (vh * 0.72))).toFixed(3));
    }
    if (stage) {
      var s = stage.getBoundingClientRect();
      stage.style.setProperty('--t', ease(clamp((vh - s.top) / (vh * 0.8))).toFixed(3));
    }
  }
  function onScroll() { if (!pending) { pending = true; requestAnimationFrame(update); } }
  window.addEventListener('scroll', onScroll, { passive: true });
  window.addEventListener('resize', onScroll);
  update();
})();
