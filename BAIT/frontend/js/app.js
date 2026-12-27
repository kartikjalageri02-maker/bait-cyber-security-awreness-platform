/* BAIT app core: utilities, theme, modal/toast, data-source switch, router, shell. */
(function () {
  'use strict';
  var B = (window.BAIT = window.BAIT || {});
  var C = window.BAIT_CONFIG;

  /* ================= Utilities ================= */
  var util = {
    esc: function (s) {
      return String(s === null || s === undefined ? '' : s).replace(/[&<>"']/g, function (c) {
        return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
      });
    },
    $: function (sel, root) { return (root || document).querySelector(sel); },
    $$: function (sel, root) { return Array.prototype.slice.call((root || document).querySelectorAll(sel)); },
    fmtDate: function (iso) {
      var d = new Date(iso); if (isNaN(d)) return '';
      return d.toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' });
    },
    fmtDateTime: function (iso) {
      var d = new Date(iso); if (isNaN(d)) return '';
      return d.toLocaleString(undefined, { day: 'numeric', month: 'short', year: 'numeric', hour: 'numeric', minute: '2-digit' });
    },
    relTime: function (iso) {
      var d = new Date(iso); if (isNaN(d)) return '';
      var s = Math.round((Date.now() - d.getTime()) / 1000);
      if (s < 60) return 'Just now';
      if (s < 3600) return Math.floor(s / 60) + ' min ago';
      if (s < 86400) return Math.floor(s / 3600) + ' h ago';
      if (s < 7 * 86400) return Math.floor(s / 86400) + ' d ago';
      return util.fmtDate(iso);
    },
    fileSize: function (b) { return b < 1048576 ? Math.max(1, Math.round(b / 1024)) + ' KB' : (b / 1048576).toFixed(1) + ' MB'; },
    initial: function (name) { return (String(name || '?').trim().charAt(0) || '?').toUpperCase(); },
    list: function (d, key) { return Array.isArray(d) ? d : ((d && d[key]) || []); },
    risk: function (level) {
      return { low: { label: 'Low risk', badge: 'badge-low' }, suspicious: { label: 'Suspicious', badge: 'badge-suspicious' }, high: { label: 'High risk', badge: 'badge-high' } }[level] || { label: 'Unknown', badge: 'badge-neutral' };
    },
    riskBadge: function (level) { var r = util.risk(level); return '<span class="badge ' + r.badge + '">' + r.label + '</span>'; },
    setLoading: function (btn, on) { if (!btn) return; btn.classList.toggle('loading', !!on); btn.disabled = !!on; },
    emptyState: function (icon, title, text, actions) {
      return '<div class="state-box"><span class="state-ic">' + B.icons.svg(icon, 24) + '</span><h3>' + util.esc(title) + '</h3><p>' + util.esc(text || '') + '</p>' + (actions ? '<div class="actions">' + actions + '</div>' : '') + '</div>';
    },
    errorState: function (err) {
      var net = err && err.kind === 'network';
      var title = net ? 'Cannot reach the BAIT server' : (err && err.kind === 'timeout' ? 'The server is taking too long' : 'Something went wrong');
      var msg = (err && err.message) || 'An unexpected error occurred.';
      var hint = net ? '<p class="small muted">Start the FastAPI backend, check the URL in Settings, or explore the interface with demo data.</p>' : '';
      var demoBtn = net && !(B.demo && B.demo.isOn()) ? '<button class="btn btn-secondary" type="button" data-demo>Explore with demo data</button>' : '';
      return '<div class="state-box error" role="alert"><span class="state-ic">' + B.icons.svg(net ? 'wifi-off' : 'alert-triangle', 24) + '</span><h3>' + title + '</h3><p>' + util.esc(msg) + '</p>' + hint +
        '<div class="actions"><button class="btn btn-primary" type="button" data-retry>' + B.icons.svg('refresh', 16) + 'Try again</button>' + demoBtn + '</div></div>';
    },
    skeleton: function () { return '<div class="skel-grid" aria-label="Loading" role="status"><div class="skeleton"></div><div class="skeleton"></div><div class="skeleton"></div><div class="skeleton"></div><div class="skeleton tall"></div></div>'; }
  };
  B.util = util;

  /* ================= Toasts & modals ================= */
  function toast(msg, type, ms) {
    var root = document.getElementById('toastRoot'); if (!root) return;
    var el = document.createElement('div');
    el.className = 'toast ' + (type || 'info');
    var ic = type === 'success' ? 'check-circle' : type === 'error' ? 'x-circle' : type === 'warn' ? 'alert-triangle' : 'info';
    el.innerHTML = B.icons.svg(ic, 18) + '<span>' + util.esc(msg) + '</span>';
    root.appendChild(el);
    setTimeout(function () { el.style.opacity = '0'; el.style.transition = 'opacity .25s'; setTimeout(function () { el.remove(); }, 260); }, ms || 4200);
  }
  B.toast = toast;

  var modalCount = 0;
  function openModal(opts) {
    var root = document.getElementById('modalRoot'), prev = document.activeElement, id = 'm' + (++modalCount);
    var back = document.createElement('div');
    back.className = 'modal-backdrop';
    back.innerHTML = '<div class="modal' + (opts.wide ? ' wide' : '') + '" role="dialog" aria-modal="true" aria-labelledby="' + id + 't">' +
      '<div class="modal-head"><h2 id="' + id + 't">' + util.esc(opts.title) + '</h2><button class="icon-btn" type="button" data-close aria-label="Close">' + B.icons.svg('x', 18) + '</button></div>' +
      '<div class="modal-body">' + (opts.body || '') + '</div>' + (opts.foot ? '<div class="modal-foot">' + opts.foot + '</div>' : '') + '</div>';
    root.appendChild(back);
    document.body.style.overflow = 'hidden';
    var dlg = back.firstChild, closed = false;

    function close(result) {
      if (closed) return; closed = true;
      document.removeEventListener('keydown', onKey, true);
      back.remove();
      if (!root.children.length) document.body.style.overflow = '';
      if (prev && prev.focus) { try { prev.focus(); } catch (e) { /* ignore */ } }
      if (opts.onClose) opts.onClose(result);
    }
    function focusables() { return util.$$('a[href],button:not([disabled]),input,select,textarea,[tabindex]:not([tabindex="-1"])', dlg).filter(function (e) { return !e.hidden && e.offsetParent !== null; }); }
    function onKey(e) {
      if (e.key === 'Escape') { e.stopPropagation(); close(false); }
      else if (e.key === 'Tab') {
        var f = focusables(); if (!f.length) return;
        var first = f[0], last = f[f.length - 1];
        if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
        else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
      }
    }
    document.addEventListener('keydown', onKey, true);
    back.addEventListener('mousedown', function (e) { if (e.target === back) close(false); });
    back.addEventListener('click', function (e) {
      var t = e.target.closest('[data-close],[data-result]'); if (!t) return;
      var r = t.getAttribute('data-result'); close(r === null ? false : r === 'true');
    });
    var f0 = focusables(); (opts.focus && util.$(opts.focus, dlg) || f0[f0.length - 1] || f0[0] || dlg).focus();
    return { el: dlg, close: close };
  }
  B.modal = openModal;
  B.confirm = function (title, message, okLabel, danger) {
    return new Promise(function (resolve) {
      openModal({ title: title, body: '<p class="muted">' + util.esc(message) + '</p>',
        foot: '<button class="btn btn-ghost" type="button" data-result="false">Cancel</button><button class="btn ' + (danger ? 'btn-danger' : 'btn-primary') + '" type="button" data-result="true">' + util.esc(okLabel || 'Confirm') + '</button>',
        onClose: resolve });
    });
  };

  /* ================= Theme ================= */
  var mq = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;
  var theme = {
    get: function () { try { return localStorage.getItem(C.THEME_KEY) || 'dark'; } catch (e) { return 'dark'; } },
    resolved: function () { var t = theme.get(); return t === 'system' ? (mq && mq.matches ? 'dark' : 'light') : t; },
    apply: function () {
      var r = theme.resolved();
      document.documentElement.setAttribute('data-theme', r);
      var m = document.querySelector('meta[name="theme-color"]'); if (m) m.setAttribute('content', r === 'dark' ? '#0b1220' : '#f3f6fb');
      var btn = document.getElementById('themeToggle');
      if (btn) { btn.innerHTML = B.icons.svg(r === 'dark' ? 'sun' : 'moon', 19); btn.setAttribute('aria-label', 'Switch to ' + (r === 'dark' ? 'light' : 'dark') + ' theme'); btn.title = 'Switch to ' + (r === 'dark' ? 'light' : 'dark') + ' theme'; }
      window.dispatchEvent(new CustomEvent('bait:theme'));
    },
    set: function (choice) { try { localStorage.setItem(C.THEME_KEY, choice); } catch (e) { /* ignore */ } theme.apply(); },
    toggle: function () { theme.set(theme.resolved() === 'dark' ? 'light' : 'dark'); }
  };
  B.theme = theme;
  if (mq && mq.addEventListener) mq.addEventListener('change', function () { if (theme.get() === 'system') theme.apply(); });

  /* ================= Data source (real API vs. labelled demo) ================= */
  var METHODS = ['getDashboard', 'getProfile', 'updateProfile', 'analyzeMessage', 'analyzeUrl', 'analyzeScreenshot', 'getSimulations', 'submitSimulationAnswer', 'getLessons', 'completeLesson', 'getProgress', 'getHistory', 'getHistoryItem'];
  B.svc = {};
  METHODS.forEach(function (m) {
    B.svc[m] = function () {
      var src = B.demo && B.demo.isOn() ? B.demo.api : B.api;
      return src[m].apply(src, arguments);
    };
  });

  /* ================= View loading helper ================= */
  B.loadView = function (view, fetcher, render) {
    var state = util.$('[data-state]', view), body = util.$('[data-body]', view);
    var id = (view._loadId = (view._loadId || 0) + 1);
    body.hidden = true; state.hidden = false; state.innerHTML = util.skeleton();
    return fetcher().then(function (data) {
      if (id !== view._loadId) return;
      state.hidden = true; state.innerHTML = ''; body.hidden = false;
      render(data);
      B.icons.hydrate(body);
      B.charts.animate(body);
    }).catch(function (err) {
      if (id !== view._loadId) return;
      if (err && err.kind === 'auth') return; // redirect handled by bait:unauthorized
      body.hidden = true; state.hidden = false; state.innerHTML = util.errorState(err);
      var retry = util.$('[data-retry]', state), demo = util.$('[data-demo]', state);
      if (retry) retry.addEventListener('click', function () { B.loadView(view, fetcher, render); });
      if (demo) demo.addEventListener('click', B.startDemo);
    });
  };

  /* ================= Views & router ================= */
  var views = {}, order = ['dashboard', 'analyze', 'simulations', 'learn', 'progress', 'history', 'settings'];
  B.register = function (name, mod) { views[name] = mod; };
  var current = null;

  function route() {
    var m = (location.hash || '').match(/^#\/([a-z]+)/), name = m && order.indexOf(m[1]) !== -1 ? m[1] : 'dashboard';
    if (!m || order.indexOf(m[1]) === -1) { history.replaceState(null, '', '#/' + name); }
    util.$$('.view').forEach(function (v) { v.hidden = v.getAttribute('data-view') !== name; });
    util.$$('[data-route]').forEach(function (a) { if (a.getAttribute('data-route') === name) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current'); });
    var mod = views[name], title = (mod && mod.title) || name;
    document.getElementById('topbarTitle').textContent = title;
    document.title = title + ' | BAIT';
    window.scrollTo(0, 0);
    if (mod) {
      if (!mod._inited && mod.init) { mod.init(util.$('#view-' + name)); }
      mod._inited = true;
      if (mod.show) mod.show(util.$('#view-' + name));
    }
    var main = document.getElementById('main'); if (main && current !== null) main.focus({ preventScroll: true });
    current = name;
  }
  B.go = function (name) { location.hash = '#/' + name; };

  /* ================= Session helpers ================= */
  B.currentUser = function () { try { return JSON.parse(localStorage.getItem(C.USER_KEY) || 'null') || {}; } catch (e) { return {}; } };
  B.setUser = function (u) {
    try { var cur = B.currentUser(); localStorage.setItem(C.USER_KEY, JSON.stringify(Object.assign({}, cur, u))); } catch (e) { /* ignore */ }
    paintUser();
  };
  B.logout = function () {
    B.api.clearSession();
    if (B.demo) B.demo.disable();
    try { localStorage.removeItem(C.DEMO_KEY); } catch (e) { /* ignore */ }
    location.href = 'login.html';
  };
  B.startDemo = function () {
    try {
      localStorage.removeItem(C.TOKEN_KEY);
      localStorage.setItem(C.DEMO_KEY, '1');
      localStorage.setItem(C.USER_KEY, JSON.stringify({ name: 'Demo User', email: 'demo@bait.local' }));
    } catch (e) { /* ignore */ }
    location.href = 'index.html';
  };
  window.addEventListener('bait:unauthorized', function () { location.href = 'login.html?expired=1'; });

  function paintUser() {
    var u = B.currentUser(), name = u.name || 'Guest';
    var set = function (id, v) { var e = document.getElementById(id); if (e) e.textContent = v; };
    set('userName', name); set('userEmail', u.email || ''); set('userAvatar', util.initial(name));
  }

  /* ================= Connection status ================= */
  var connTimer = null;
  function setConn(state, text) {
    var el = document.getElementById('connStatus'); if (!el) return;
    el.setAttribute('data-state', state); util.$('.conn-text', el).textContent = text;
    window.dispatchEvent(new CustomEvent('bait:conn', { detail: state }));
  }
  B.checkConnection = function () {
    if (B.demo && B.demo.isOn()) { setConn('demo', 'Demo preview (no server)'); return Promise.resolve('demo'); }
    return B.api.ping().then(function (r) { setConn(r.reachable ? 'online' : 'offline', r.reachable ? 'Server connected' : 'Server unreachable'); return r.reachable ? 'online' : 'offline'; });
  };

  /* ================= PWA ================= */
  function registerSW() {
    if (!('serviceWorker' in navigator) || location.protocol === 'file:') return;
    window.addEventListener('load', function () { navigator.serviceWorker.register('service-worker.js').catch(function () { /* optional */ }); });
  }

  /* ================= Boot ================= */
  function bootApp() {
    paintUser();
    var demo = B.demo && B.demo.isOn();
    document.getElementById('demoBanner').hidden = !demo;
    document.getElementById('demoExit').addEventListener('click', B.logout);
    var off = document.getElementById('offlineBanner');
    function net() { off.hidden = navigator.onLine !== false; }
    window.addEventListener('online', function () { net(); B.checkConnection(); }); window.addEventListener('offline', net); net();

    document.getElementById('moreBtn').addEventListener('click', function () {
      var links = [['progress', 'trending-up', 'My Progress'], ['history', 'history', 'History'], ['settings', 'settings', 'Settings']];
      var m = openModal({ title: 'More', body: links.map(function (l) { return '<a class="sheet-link" href="#/' + l[0] + '" data-close>' + B.icons.svg(l[1], 20) + l[2] + '</a>'; }).join('') +
        '<button class="sheet-link" type="button" id="sheetLogout">' + B.icons.svg('log-out', 20) + 'Log out</button>' });
      util.$('#sheetLogout', m.el).addEventListener('click', function () { m.close(); B.logout(); });
    });

    // Refresh the stored profile name in the background (real mode only)
    if (!demo && B.api.getToken()) {
      B.api.getProfile().then(function (p) { if (p && (p.name || p.email)) B.setUser({ name: p.name, email: p.email }); }).catch(function () { /* views surface errors */ });
    }
    B.checkConnection();
    connTimer = setInterval(function () { if (!document.hidden) B.checkConnection(); }, 45000);

    window.addEventListener('hashchange', route);
    route();
  }

  document.addEventListener('DOMContentLoaded', function () {
    var tt = document.getElementById('themeToggle');
    if (tt) tt.addEventListener('click', theme.toggle);
    theme.apply();
    if (document.body.getAttribute('data-page') === 'app') bootApp();
    registerSW();
  });
})();
