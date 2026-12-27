/* Login and registration pages: validation, API calls, demo entry. */
(function () {
  'use strict';
  var B = window.BAIT, C = window.BAIT_CONFIG, U = B.util;

  document.addEventListener('DOMContentLoaded', function () {
    var login = document.getElementById('loginForm'), reg = document.getElementById('registerForm');
    var alertBox = document.getElementById('formAlert');
    var EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

    function showAlert(msg, type) {
      alertBox.className = 'alert alert-' + (type || 'error'); alertBox.innerHTML = B.icons.svg(type === 'success' ? 'check-circle' : 'alert-triangle', 18) + '<span>' + U.esc(msg) + '</span>'; alertBox.hidden = false;
    }
    function fieldError(id, msg) {
      var input = document.getElementById(id), err = document.getElementById(id + 'Error');
      if (err) err.textContent = msg || '';
      if (input) { input.classList.toggle('invalid', !!msg); input.setAttribute('aria-invalid', msg ? 'true' : 'false'); }
      return !msg;
    }
    function bindClear(ids) { ids.forEach(function (id) { var el = document.getElementById(id); if (el) el.addEventListener('input', function () { fieldError(id, ''); alertBox.hidden = true; }); }); }
    function apiErrorMessage(err) {
      if (err && err.kind === 'network') return err.message + ' You can still explore the interface with demo data.';
      return (err && err.message) || 'Something went wrong. Please try again.';
    }
    function applyServerFieldErrors(err) {
      var shown = false;
      if (err && err.fieldErrors) Object.keys(err.fieldErrors).forEach(function (k) { if (document.getElementById(k)) { fieldError(k, err.fieldErrors[k]); shown = true; } });
      return shown;
    }

    // Password visibility toggle
    var tg = document.getElementById('togglePw');
    if (tg) tg.addEventListener('click', function () {
      var pw = document.getElementById('password'), show = pw.type === 'password';
      pw.type = show ? 'text' : 'password';
      tg.setAttribute('aria-pressed', show ? 'true' : 'false'); tg.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
      tg.innerHTML = B.icons.svg(show ? 'eye-off' : 'eye', 18);
    });

    // Demo entry (login page)
    var demoBtn = document.getElementById('demoBtn');
    if (demoBtn) demoBtn.addEventListener('click', B.startDemo);

    if (/[?&]expired=1/.test(location.search) && alertBox) showAlert('Your session has expired. Please sign in again.', 'error');

    /* ---------- Login ---------- */
    if (login) {
      bindClear(['email', 'password']);
      login.addEventListener('submit', function (e) {
        e.preventDefault();
        var email = document.getElementById('email').value.trim(), pw = document.getElementById('password').value;
        var ok = fieldError('email', !email ? 'Enter your email address.' : !EMAIL.test(email) ? 'Enter a valid email address.' : '');
        ok = fieldError('password', !pw ? 'Enter your password.' : '') && ok;
        if (!ok) { (document.querySelector('.invalid') || {}).focus && document.querySelector('.invalid').focus(); return; }
        var btn = document.getElementById('submitBtn'); U.setLoading(btn, true); alertBox.hidden = true;
        B.api.login({ email: email, password: pw }).then(function (res) {
          var token = res && (res.access_token || res.token);
          if (!token) throw new B.api.ApiError('The server did not return a session token.', 0, 'http');
          B.api.setSession(token, (res.user) || { email: email, name: email.split('@')[0] });
          location.href = 'index.html';
        }).catch(function (err) {
          U.setLoading(btn, false);
          if (err.kind === 'validation' && applyServerFieldErrors(err)) return;
          showAlert(err.status === 401 ? 'Incorrect email or password.' : apiErrorMessage(err));
        });
      });
    }

    /* ---------- Registration ---------- */
    if (reg) {
      bindClear(['name', 'email', 'password', 'confirm', 'terms']);
      var pw = document.getElementById('password'), meter = document.querySelector('.strength');
      pw.addEventListener('input', function () {
        var v = pw.value, s = 0;
        if (v.length >= 8) s++; if (/[a-z]/.test(v) && /[A-Z]/.test(v)) s++; if (/\d/.test(v)) s++; if (/[^A-Za-z0-9]/.test(v) || v.length >= 12) s++;
        meter.setAttribute('data-level', v ? s : 0);
      });
      reg.addEventListener('submit', function (e) {
        e.preventDefault();
        var val = function (id) { return document.getElementById(id).value; };
        var name = val('name').trim(), email = val('email').trim(), p = val('password'), c = val('confirm');
        var ok = fieldError('name', name.length < 2 ? 'Enter your full name.' : '');
        ok = fieldError('email', !email ? 'Enter your email address.' : !EMAIL.test(email) ? 'Enter a valid email address.' : '') && ok;
        ok = fieldError('password', p.length < 8 ? 'Use at least 8 characters.' : !(/[A-Za-z]/.test(p) && /\d/.test(p)) ? 'Include both letters and numbers.' : '') && ok;
        ok = fieldError('confirm', c !== p ? 'Passwords do not match.' : '') && ok;
        var termsOk = document.getElementById('terms').checked;
        var te = document.getElementById('termsError'); te.textContent = termsOk ? '' : 'Please confirm to continue.'; ok = ok && termsOk;
        if (!ok) { var bad = document.querySelector('.invalid'); if (bad) bad.focus(); return; }

        var btn = document.getElementById('submitBtn'); U.setLoading(btn, true); alertBox.hidden = true;
        B.api.register({ name: name, email: email, password: p }).then(function (res) {
          var token = res && (res.access_token || res.token);
          if (token) return { token: token, user: res.user };
          return B.api.login({ email: email, password: p }).then(function (r) { return { token: r && (r.access_token || r.token), user: r && r.user }; });
        }).then(function (s) {
          if (!s.token) { location.href = 'login.html'; return; }
          B.api.setSession(s.token, s.user || { name: name, email: email });
          location.href = 'index.html';
        }).catch(function (err) {
          U.setLoading(btn, false);
          if (err.kind === 'validation' && applyServerFieldErrors(err)) return;
          showAlert(err.status === 409 ? 'An account with this email already exists. Try signing in.' : apiErrorMessage(err));
        });
      });
    }
  });
})();
