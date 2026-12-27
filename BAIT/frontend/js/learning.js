/* Cyber Learning Center. Lesson text is bundled (works offline); completion comes from the server. */
(function () {
  'use strict';
  var B = window.BAIT, U = B.util;
  var status = {}, statusKnown = false, view;

  function $(id) { return document.getElementById(id); }
  function done(id) { return !!status[id]; }

  function badge(id) {
    if (!statusKnown) return '<span class="badge badge-neutral">Status unavailable</span>';
    return done(id) ? '<span class="badge badge-low">Completed</span>' : '<span class="badge badge-neutral">Not started</span>';
  }

  function renderBrowse() {
    $('lessonReader').hidden = true; $('lessonReader').innerHTML = ''; $('learnBrowse').hidden = false;
    var L = B.content.lessons, n = L.filter(function (l) { return done(l.id); }).length, pct = Math.round((n / L.length) * 100);
    $('learnSummary').innerHTML = '<div><strong>' + (statusKnown ? n + ' of ' + L.length + ' lessons completed' : L.length + ' lessons available') + '</strong><div class="muted small">' + (statusKnown ? 'Finish them all to unlock a full awareness score.' : 'Sign-in status could not be loaded, but you can still read every lesson.') + '</div></div>' +
      '<div class="progress teal" role="progressbar" aria-valuenow="' + pct + '" aria-valuemin="0" aria-valuemax="100"><span style="width:' + pct + '%"></span></div><strong>' + pct + '%</strong>';
    $('lessonGrid').innerHTML = L.map(function (l) {
      return '<button type="button" class="card lesson-card" data-lesson="' + l.id + '"><div class="lesson-top">' + B.icon(l.icon, 22, 'quick-ic') + badge(l.id) + '</div>' +
        '<div><h3>' + U.esc(l.title) + '</h3></div><p>' + U.esc(l.summary) + '</p>' +
        '<div class="lesson-foot"><span class="row">' + B.icons.svg('clock', 14) + l.minutes + ' min · ' + l.level + '</span><span class="row">' + B.icons.svg('download', 14) + 'Offline</span></div></button>';
    }).join('');
  }

  function list(arr, cls, icon) { return '<ul class="' + cls + '">' + arr.map(function (x) { return '<li>' + B.icons.svg(icon, 16) + '<span>' + U.esc(x) + '</span></li>'; }).join('') + '</ul>'; }

  function openLesson(id) {
    var l = B.content.lesson(id); if (!l) return;
    var idx = B.content.lessons.indexOf(l), next = B.content.lessons[idx + 1];
    $('learnBrowse').hidden = true; var r = $('lessonReader'); r.hidden = false;
    r.innerHTML = '<div class="reader"><button class="btn btn-ghost btn-sm" type="button" id="lsBack">' + B.icons.svg('arrow-left', 16) + 'All lessons</button>' +
      '<article class="card reader-card" style="margin-top:14px"><header><div class="row" style="gap:8px;flex-wrap:wrap"><span class="badge badge-info">' + l.level + '</span><span class="muted small">' + l.minutes + ' min read</span><span id="lsBadge">' + badge(id) + '</span></div><h1>' + U.esc(l.title) + '</h1></header>' +
      '<section><h3 class="rd">' + B.icons.svg('book-open', 18) + 'What you need to know</h3>' + l.explanation.map(function (p) { return '<p class="explain" style="margin-bottom:10px">' + U.esc(p) + '</p>'; }).join('') + '</section>' +
      '<section><h3 class="rd">' + B.icons.svg('message-square', 18) + 'Example</h3><div class="example-box"><span class="mono">' + U.esc(l.example.text) + '</span><p>' + U.esc(l.example.note) + '</p></div></section>' +
      '<section><h3 class="rd">' + B.icons.svg('alert-triangle', 18) + 'Important warning signs</h3>' + list(l.warnings, 'warn-list', 'alert-triangle') + '</section>' +
      '<section><h3 class="rd">' + B.icons.svg('shield-check', 18) + 'Practical safety tips</h3>' + list(l.tips, 'checklist', 'check') + '</section>' +
      '<footer class="reader-foot"><div id="lsMsg" class="muted small" role="status"></div><div class="actions" style="margin:0"><button class="btn ' + (done(id) ? 'btn-secondary' : 'btn-primary') + '" type="button" id="lsComplete"' + (done(id) ? ' disabled' : '') + '>' + (done(id) ? 'Completed' : 'Mark as complete') + '</button>' +
      (next ? '<button class="btn btn-secondary" type="button" data-next="' + next.id + '">Next: ' + U.esc(next.title) + '</button>' : '') + '</div></footer></article></div>';
    window.scrollTo(0, 0);
    var btn = U.$('#lsComplete', r);
    btn.addEventListener('click', function () {
      U.setLoading(btn, true);
      B.svc.completeLesson(id).then(function () {
        status[id] = true; statusKnown = true; btn.classList.remove('loading', 'btn-primary'); btn.classList.add('btn-secondary'); btn.textContent = 'Completed'; btn.disabled = true;
        U.$('#lsBadge', r).innerHTML = badge(id); B.toast('Lesson completed. Nice work!', 'success');
      }).catch(function (err) { U.setLoading(btn, false); U.$('#lsMsg', r).textContent = ''; B.toast((err.kind === 'network' ? 'Cannot reach the server to save progress. ' : '') + (err.message || 'Could not save progress.'), 'error'); });
    });
  }

  B.register('learn', {
    title: 'Learn',
    init: function (v) {
      view = v;
      $('lessonGrid').addEventListener('click', function (e) { var c = e.target.closest('[data-lesson]'); if (c) openLesson(c.getAttribute('data-lesson')); });
      $('lessonReader').addEventListener('click', function (e) {
        if (e.target.closest('#lsBack')) { renderBrowse(); window.scrollTo(0, 0); return; }
        var n = e.target.closest('[data-next]'); if (n) openLesson(n.getAttribute('data-next'));
      });
    },
    show: function () {
      var pending = B.pendingLesson; B.pendingLesson = null;
      renderBrowse(); // content is local, so it renders immediately (and offline)
      $('learnNotice').innerHTML = '';
      B.svc.getLessons().then(function (d) {
        status = {}; U.list(d, 'lessons').forEach(function (x) { status[x.id] = !!(x.completed || x.is_completed); }); statusKnown = true;
        if ($('lessonReader').hidden) renderBrowse(); else { var r = $('lessonReader'); if (!r.hidden && pending) openLesson(pending); }
        if (pending) openLesson(pending);
      }).catch(function (err) {
        statusKnown = false;
        if (err && err.kind === 'auth') return;
        $('learnNotice').innerHTML = '<div class="alert alert-warn" role="status">' + B.icons.svg('wifi-off', 18) + '<span>Completion status could not be loaded' + (err && err.kind === 'network' ? ' (server unreachable or you are offline)' : '') + '. Lessons are still available to read.</span></div>';
        renderBrowse(); if (pending) openLesson(pending);
      });
    }
  });
})();
