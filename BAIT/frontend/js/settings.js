/* Profile & Settings view. */
(function () {
  'use strict';
  var B = window.BAIT, U = B.util, C = window.BAIT_CONFIG;
  function $(id) { return document.getElementById(id); }

  function paintTheme() {
    var cur = B.theme.get();
    U.$$('#themeSeg .seg-btn').forEach(function (b) { b.setAttribute('aria-checked', b.getAttribute('data-theme-choice') === cur ? 'true' : 'false'); });
  }
  function paintConn(state) {
    var b = $('connBadge'); if (!b) return;
    var map = { online: ['badge-low', 'Connected'], offline: ['badge-high', 'Unreachable'], demo: ['badge-suspicious', 'Demo mode'] }, m = map[state] || ['badge-neutral', 'Unknown'];
    b.className = 'badge ' + m[0]; b.textContent = m[1];
  }

  function render(p) {
    var name = p.name || B.currentUser().name || '';
    $('setName').textContent = name || 'Your account'; $('setEmail').textContent = p.email || '';
    $('setAvatar').textContent = U.initial(name); $('setNameInput').value = name; $('setEmailInput').value = p.email || '';
    $('setLang').value = p.language || p.preferred_language || 'en';
    $('setLevel').value = p.literacy_level || p.digital_literacy || 'beginner';
    $('apiBase').value = C.API_BASE_URL;
    var demo = B.demo && B.demo.isOn();
    $('apiBase').disabled = demo; $('apiTest').disabled = demo; $('apiSave').disabled = demo; $('apiReset').disabled = demo;
    $('apiMsg').textContent = demo ? 'Demo mode runs locally and does not use the server.' : 'Default: ' + C.DEFAULT_API_BASE_URL;
    paintTheme(); B.checkConnection().then(paintConn);
  }

  B.register('settings', {
    title: 'Settings',
    init: function () {
      U.$$('#themeSeg .seg-btn').forEach(function (b) { b.addEventListener('click', function () { B.theme.set(b.getAttribute('data-theme-choice')); }); });
      window.addEventListener('bait:theme', paintTheme);
      window.addEventListener('bait:conn', function (e) { paintConn(e.detail); });

      $('profileForm').addEventListener('submit', function (e) {
        e.preventDefault();
        var name = $('setNameInput').value.trim(), err = $('setNameError');
        if (name.length < 2) { err.textContent = 'Enter your full name.'; $('setNameInput').classList.add('invalid'); $('setNameInput').focus(); return; }
        err.textContent = ''; $('setNameInput').classList.remove('invalid');
        var btn = $('profileSave'); U.setLoading(btn, true);
        B.svc.updateProfile({ name: name, language: $('setLang').value, literacy_level: $('setLevel').value }).then(function (p) {
          B.setUser({ name: (p && p.name) || name }); $('setName').textContent = (p && p.name) || name; $('setAvatar').textContent = U.initial(name);
          B.toast('Profile saved.', 'success');
        }).catch(function (e2) {
          if (e2.fieldErrors && e2.fieldErrors.name) { err.textContent = e2.fieldErrors.name; return; }
          B.toast(e2.message || 'Could not save your profile.', 'error');
        }).then(function () { U.setLoading(btn, false); });
      });

      function readUrl() {
        var v = $('apiBase').value.trim().replace(/\/+$/, '');
        try { var u = new URL(v); if (u.protocol !== 'http:' && u.protocol !== 'https:') throw 0; return v; } catch (e) { $('apiMsg').textContent = 'Enter a full URL such as http://127.0.0.1:8000'; $('apiBase').focus(); return null; }
      }
      $('apiTest').addEventListener('click', function () {
        var url = readUrl(); if (!url) return;
        var btn = $('apiTest'); U.setLoading(btn, true); $('apiMsg').textContent = 'Testing…';
        var ctrl = new AbortController(), t = setTimeout(function () { ctrl.abort(); }, 6000), t0 = performance.now();
        fetch(url + '/health', { signal: ctrl.signal }).then(function (r) {
          $('apiMsg').textContent = 'Server responded (HTTP ' + r.status + ') in ' + Math.round(performance.now() - t0) + ' ms.'; paintConn('online');
        }).catch(function () { $('apiMsg').textContent = 'Could not reach ' + url + '. Check that the backend is running and CORS allows this origin.'; paintConn('offline'); })
          .then(function () { clearTimeout(t); U.setLoading(btn, false); });
      });
      $('apiSave').addEventListener('click', function () {
        var url = readUrl(); if (!url) return;
        try { localStorage.setItem(C.API_BASE_KEY, url); } catch (e) { B.toast('Could not store the setting in this browser.', 'error'); return; }
        B.toast('Server URL saved. Reloading…', 'success'); setTimeout(function () { location.reload(); }, 600);
      });
      $('apiReset').addEventListener('click', function () {
        try { localStorage.removeItem(C.API_BASE_KEY); } catch (e) { /* ignore */ }
        B.toast('Server URL reset. Reloading…', 'success'); setTimeout(function () { location.reload(); }, 600);
      });
      $('logoutBtn').addEventListener('click', function () {
        B.confirm('Log out of BAIT?', 'You will need to sign in again to see your progress.', 'Log out', true).then(function (ok) { if (ok) B.logout(); });
      });
    },
    show: function (v) { B.loadView(v, B.svc.getProfile, render); }
  });
})();
