/* Scam Analyzer: message, URL and screenshot modes + shared result renderer. */
(function () {
  'use strict';
  var B = window.BAIT, U = B.util, C = window.BAIT_CONFIG;

  /* ---------- Shared result renderer (also used by History) ---------- */
  var VERDICT = {
    low: ['Looks low risk', 'No strong scam indicators were found. Stay alert if anything feels off.'],
    suspicious: ['Be careful: this looks suspicious', 'Some warning signs were found. Verify before you act.'],
    high: ['High risk: likely a scam', 'Strong scam indicators were found. Do not engage.']
  };
  var KINDS = { message: 'Message', url: 'URL', screenshot: 'Screenshot' };

  function normalize(r) {
    var level = String(r.risk_level || r.risk || 'low').toLowerCase();
    if (level === 'medium' || level === 'moderate') level = 'suspicious';
    if (level === 'safe') level = 'low';
    if (level === 'critical') level = 'high';
    var signals = (r.signals || r.warning_signs || r.indicators || []).map(function (s) {
      return typeof s === 'string' ? { title: s, severity: 'medium' } : { title: s.title || s.name || 'Warning sign', detail: s.detail || s.description || '', severity: String(s.severity || 'medium').toLowerCase() };
    });
    return { level: level, score: Math.round(r.risk_score !== undefined ? r.risk_score : (r.score || 0)), signals: signals, explanation: r.explanation || r.summary || '',
      actions: r.recommended_actions || r.safe_actions || r.recommendations || [], info: r.url_info || r.extracted_info || null, demo: !!r.demo, kind: r.kind || r.type, created: r.created_at };
  }
  function label(k) { var s = k.replace(/_/g, ' '); return s.charAt(0).toUpperCase() + s.slice(1); }

  B.resultHTML = function (raw, actionsHtml) {
    var r = normalize(raw), v = VERDICT[r.level] || VERDICT.low;
    var h = '<div class="result">';
    if (r.demo) h += '<span class="demo-tag">' + B.icons.svg('info', 14) + 'Demo preview result: local sample logic, not the BAIT backend</span>';
    h += '<div class="result-top">' + B.charts.gauge(r.score, r.level) + '<div class="result-verdict">' + U.riskBadge(r.level) + '<h2>' + v[0] + '</h2><p>' + v[1] +
      (r.kind && KINDS[r.kind] ? ' <span class="muted">(' + KINDS[r.kind] + ' analysis' + (r.created ? ', ' + U.fmtDateTime(r.created) : '') + ')</span>' : '') + '</p></div></div>';

    h += '<section class="res-section"><h3>' + B.icons.svg('alert-triangle', 15) + 'Warning signs detected</h3>' +
      (r.signals.length ? r.signals.map(function (s) {
        return '<div class="signal"><span class="sev ' + U.esc(s.severity) + '" title="' + U.esc(s.severity) + ' severity"></span><div><strong>' + U.esc(s.title) + '</strong>' + (s.detail ? '<span>' + U.esc(s.detail) + '</span>' : '') + '</div></div>';
      }).join('') : '<p class="muted small">No specific warning signs were reported.</p>') + '</section>';

    if (r.explanation) h += '<section class="res-section"><h3>' + B.icons.svg('file-text', 15) + 'Explanation of findings</h3><p class="explain">' + U.esc(r.explanation) + '</p></section>';

    if (r.info && typeof r.info === 'object') {
      h += '<section class="res-section"><h3>' + B.icons.svg('link', 15) + 'Extracted URL information</h3><dl class="kv">' +
        Object.keys(r.info).map(function (k) {
          var v2 = r.info[k]; if (typeof v2 === 'boolean') v2 = v2 ? 'Yes' : 'No'; if (v2 === null || v2 === '') v2 = 'none';
          return '<dt>' + U.esc(label(k)) + '</dt><dd>' + U.esc(typeof v2 === 'object' ? JSON.stringify(v2) : v2) + '</dd>';
        }).join('') + '</dl></section>';
    }

    if (r.actions.length) h += '<section class="res-section"><h3>' + B.icons.svg('shield-check', 15) + 'Recommended safe actions</h3><ul class="checklist">' +
      r.actions.map(function (a) { return '<li>' + B.icons.svg('check', 16) + '<span>' + U.esc(typeof a === 'string' ? a : (a.text || a.title || '')) + '</span></li>'; }).join('') + '</ul></section>';
    if (actionsHtml) h += '<div class="result-actions">' + actionsHtml + '</div>';
    return h + '</div>';
  };

  /* ---------- Analyzer view ---------- */
  var EXAMPLES = {
    message: [
      ['Fake KYC alert', 'Dear customer, your bank account will be BLOCKED today due to pending KYC. Update immediately: http://bank-kyc-verify.top/update or share the OTP sent to your phone.'],
      ['Prize message', 'Congratulations! You have won Rs 25,00,000 in the Lucky Draw. Pay Rs 999 processing fee to claim your prize within 2 hours.'],
      ['Normal delivery SMS', 'Your order #48213 has been shipped and will arrive on Friday. Track it in the app.']
    ],
    url: [
      ['Look-alike login', 'https://www.amaz0n-offers.shop/login'],
      ['Brand in subdomain', 'http://hdfcbank.com.account-verify.top/kyc'],
      ['Ordinary website', 'https://www.wikipedia.org/']
    ]
  };

  var view, resultBody, resultCard, mode = 'message', file = null, previewUrl = null, busy = false, lastRun = null;

  function $(id) { return document.getElementById(id); }

  function showEmpty() {
    resultBody.innerHTML = '<div class="result-empty">' + U.emptyState('shield-check', 'Results will appear here', 'Analyse a message, link or screenshot to see its risk score, warning signs and the safest next steps.') + '</div>';
  }
  function showLoading(text) {
    resultCard.setAttribute('aria-busy', 'true');
    resultBody.innerHTML = '<div class="result-loading"><div class="state-box"><span class="state-ic"><span class="spinner-ring"></span></span><h3>' + U.esc(text) + '</h3><p>This usually takes a few seconds.</p></div></div>';
  }
  function showError(err) {
    resultCard.setAttribute('aria-busy', 'false');
    resultBody.innerHTML = U.errorState(err);
    var retry = U.$('[data-retry]', resultBody), demo = U.$('[data-demo]', resultBody);
    if (retry) retry.addEventListener('click', function () { if (lastRun) lastRun(); });
    if (demo) demo.addEventListener('click', B.startDemo);
  }
  function showResult(res, resetFn) {
    resultCard.setAttribute('aria-busy', 'false');
    resultBody.innerHTML = B.resultHTML(res, '<button class="btn btn-secondary btn-sm" type="button" id="resAgain">' + B.icons.svg('refresh', 16) + 'Analyse another</button><a class="btn btn-ghost btn-sm" href="#/history">View in history</a>');
    B.charts.animate(resultBody);
    U.$('#resAgain', resultBody).addEventListener('click', function () { resetFn(); showEmpty(); });
    if (window.innerWidth <= 1180) resultCard.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  function run(btn, loadingText, fn, onDone, reset) {
    if (busy) return;
    busy = true; U.setLoading(btn, true); showLoading(loadingText);
    lastRun = function () { run(btn, loadingText, fn, onDone, reset); };
    fn().then(function (res) { showResult(res, reset); if (onDone) onDone(res); })
      .catch(function (err) { if (err && err.kind === 'validation' && mode === 'url') { resultBody.innerHTML = ''; showEmpty(); setErr('urlError', err.message); resultCard.setAttribute('aria-busy', 'false'); } else showError(err); })
      .then(function () { busy = false; U.setLoading(btn, false); if (btn === $('shotAnalyze')) btn.disabled = !file; });
  }
  function setErr(id, msg) { var e = $(id); e.textContent = msg || ''; }

  function setMode(m, focusTab) {
    mode = m;
    U.$$('.tab', view).forEach(function (t) { var on = t.getAttribute('data-mode') === m; t.setAttribute('aria-selected', on ? 'true' : 'false'); t.tabIndex = on ? 0 : -1; if (on && focusTab) t.focus(); });
    ['message', 'url', 'screenshot'].forEach(function (x) { $('panel-' + x).hidden = x !== m; });
  }

  function chips(id, items, target, afterFill) {
    $(id).innerHTML = items.map(function (e, i) { return '<button type="button" class="chip" data-i="' + i + '">' + U.esc(e[0]) + '</button>'; }).join('');
    $(id).addEventListener('click', function (e) {
      var b = e.target.closest('.chip'); if (!b) return;
      var el = $(target); el.value = items[+b.getAttribute('data-i')][1]; el.dispatchEvent(new Event('input')); el.focus(); if (afterFill) afterFill();
    });
  }

  function setFile(f) {
    setErr('fileError', '');
    if (!f) return;
    if (C.ACCEPTED_IMAGE_TYPES.indexOf(f.type) === -1) { setErr('fileError', 'Unsupported file type. Please choose a PNG, JPG or WEBP image.'); return; }
    if (f.size > C.MAX_UPLOAD_MB * 1048576) { setErr('fileError', 'That image is ' + U.fileSize(f.size) + '. The maximum size is ' + C.MAX_UPLOAD_MB + ' MB.'); return; }
    clearFile(true); file = f; previewUrl = URL.createObjectURL(f);
    $('previewImg').src = previewUrl; $('fileName').textContent = f.name; $('fileMeta').textContent = f.type.replace('image/', '').toUpperCase() + ' · ' + U.fileSize(f.size);
    $('filePreview').hidden = false; $('dropzone').hidden = true; $('shotAnalyze').disabled = false;
  }
  function clearFile(keepErr) {
    if (previewUrl) { URL.revokeObjectURL(previewUrl); previewUrl = null; }
    file = null; $('fileInput').value = ''; $('filePreview').hidden = true; $('dropzone').hidden = false; $('previewImg').removeAttribute('src'); $('shotAnalyze').disabled = true;
    if (!keepErr) setErr('fileError', '');
  }

  B.register('analyze', {
    title: 'Analyze',
    init: function (v) {
      view = v; resultBody = $('resultBody'); resultCard = $('resultCard'); showEmpty();

      // Tabs (click + arrow keys)
      var tabs = U.$$('.tab', view);
      tabs.forEach(function (t) {
        t.addEventListener('click', function () { setMode(t.getAttribute('data-mode')); });
        t.addEventListener('keydown', function (e) {
          var i = tabs.indexOf(t), n = e.key === 'ArrowRight' ? (i + 1) % tabs.length : e.key === 'ArrowLeft' ? (i + tabs.length - 1) % tabs.length : e.key === 'Home' ? 0 : e.key === 'End' ? tabs.length - 1 : -1;
          if (n > -1) { e.preventDefault(); setMode(tabs[n].getAttribute('data-mode'), true); }
        });
      });

      // Message
      var msg = $('msgInput');
      msg.addEventListener('input', function () { $('msgCount').textContent = msg.value.length + ' / ' + C.MAX_MESSAGE_CHARS; setErr('msgError', ''); });
      chips('msgExamples', EXAMPLES.message, 'msgInput');
      $('msgClear').addEventListener('click', function () { msg.value = ''; msg.dispatchEvent(new Event('input')); showEmpty(); msg.focus(); });
      $('msgAnalyze').addEventListener('click', function () {
        var text = msg.value.trim();
        if (text.length < 5) { setErr('msgError', 'Paste the message you want to check (at least a few words).'); msg.focus(); return; }
        run($('msgAnalyze'), 'Analysing message…', function () { return B.svc.analyzeMessage(text); }, null, function () { msg.value = ''; msg.dispatchEvent(new Event('input')); msg.focus(); });
      });

      // URL
      var url = $('urlInput');
      url.addEventListener('input', function () { setErr('urlError', ''); });
      chips('urlExamples', EXAMPLES.url, 'urlInput');
      $('urlClear').addEventListener('click', function () { url.value = ''; setErr('urlError', ''); showEmpty(); url.focus(); });
      function runUrl() {
        var v = url.value.trim();
        if (!v) { setErr('urlError', 'Enter the link you want to check.'); url.focus(); return; }
        if (/\s/.test(v) || v.length > 2048) { setErr('urlError', 'Enter a single web address without spaces.'); url.focus(); return; }
        try { new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(v) ? v : 'https://' + v); } catch (e) { setErr('urlError', 'That does not look like a valid web address.'); url.focus(); return; }
        run($('urlAnalyze'), 'Analysing link…', function () { return B.svc.analyzeUrl(v); }, null, function () { url.value = ''; url.focus(); });
      }
      $('urlAnalyze').addEventListener('click', runUrl);
      url.addEventListener('keydown', function (e) { if (e.key === 'Enter') runUrl(); });

      // Screenshot
      var dz = $('dropzone'), fi = $('fileInput');
      dz.addEventListener('click', function (e) { if (e.target !== fi) fi.click(); });
      dz.addEventListener('keydown', function (e) { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); fi.click(); } });
      fi.addEventListener('change', function () { setFile(fi.files && fi.files[0]); });
      ['dragenter', 'dragover'].forEach(function (ev) { dz.addEventListener(ev, function (e) { e.preventDefault(); dz.classList.add('drag'); }); });
      ['dragleave', 'drop'].forEach(function (ev) { dz.addEventListener(ev, function (e) { e.preventDefault(); dz.classList.remove('drag'); }); });
      dz.addEventListener('drop', function (e) { setFile(e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]); });
      $('fileRemove').addEventListener('click', function () { clearFile(); showEmpty(); });
      $('shotAnalyze').addEventListener('click', function () {
        if (!file) { setErr('fileError', 'Choose a screenshot first.'); return; }
        var f = file;
        run($('shotAnalyze'), 'Analysing screenshot…', function () { return B.svc.analyzeScreenshot(f); }, null, function () { clearFile(); });
      });
      // Prevent the browser from navigating away if a file is dropped outside the zone
      window.addEventListener('dragover', function (e) { if (e.dataTransfer && e.dataTransfer.types && e.dataTransfer.types.indexOf('Files') !== -1) e.preventDefault(); });
      window.addEventListener('drop', function (e) { if (e.target.closest && !e.target.closest('#dropzone')) e.preventDefault(); });
    },
    show: function () { /* state is kept while navigating */ }
  });
})();
