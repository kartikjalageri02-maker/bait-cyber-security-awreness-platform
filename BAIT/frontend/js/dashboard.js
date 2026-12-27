/* Dashboard view. */
(function () {
  'use strict';
  var B = window.BAIT, U = B.util;

  function scoreWord(s) { return s >= 70 ? ['Strong', 'low'] : s >= 40 ? ['Building', 'suspicious'] : ['Getting started', 'high']; }

  function statCard(icon, cls, label, value, sub, extra) {
    return '<article class="card stat"><div class="stat-top"><span>' + label + '</span>' + B.icon(icon, 18, cls) + '</div>' +
      '<div class="stat-value">' + value + '</div>' + (extra || '') + '<div class="stat-sub">' + sub + '</div></article>';
  }

  function activityItem(a) {
    var icon = a.type === 'analysis' ? 'scan-search' : a.type === 'simulation' ? 'target' : 'book-open';
    var cls = a.risk_level || (a.type === 'lesson' ? 'teal' : 'info');
    return '<div class="list-item">' + B.icon(icon, 18, 'list-ic ' + cls) +
      '<div class="list-main"><strong>' + U.esc(a.title) + '</strong><small>' + U.esc(a.detail || '') + '</small></div>' +
      '<span class="list-meta">' + U.relTime(a.created_at) + '</span></div>';
  }

  function render(d) {
    var name = (d.user && d.user.name) || B.currentUser().name || 'there';
    document.getElementById('dashGreeting').textContent = 'Welcome back, ' + name.split(' ')[0];
    document.getElementById('dashDate').textContent = new Date().toLocaleDateString(undefined, { weekday: 'long', day: 'numeric', month: 'long' });

    var score = Math.round(d.awareness_score || 0), w = scoreWord(score);
    var lp = d.learning_progress || {}, done = lp.completed || 0, total = lp.total || 0, pct = total ? Math.round((done / total) * 100) : 0;
    var sims = d.simulations_completed || 0, analysed = d.content_analyzed !== undefined ? d.content_analyzed : (d.content_analysed || 0);

    document.getElementById('dashStats').innerHTML =
      '<article class="card stat"><div class="stat-top"><span>Security awareness</span>' + B.icon('shield-check', 18) + '</div><div class="stat-ring">' + B.charts.ring(score, 84) +
        '<div><div class="score-label badge badge-' + w[1] + '">' + w[0] + '</div><div class="stat-sub" style="margin-top:6px">out of 100</div></div></div></article>' +
      statCard('target', 'teal', 'Simulations completed', sims, sims ? 'Keep practising' : 'Try your first scenario') +
      statCard('scan-search', 'warn', 'Content analysed', analysed, analysed ? 'Messages, links and screenshots' : 'Nothing analysed yet') +
      statCard('graduation-cap', '', 'Learning progress', done + '<small>/ ' + total + ' lessons</small>', pct + '% complete', '<div class="progress teal" role="progressbar" aria-valuenow="' + pct + '" aria-valuemin="0" aria-valuemax="100"><span style="width:' + pct + '%"></span></div>');

    var acts = U.list(d.recent_activity, 'items');
    document.getElementById('dashActivity').innerHTML = acts.length ? acts.slice(0, 6).map(activityItem).join('') :
      U.emptyState('history', 'No activity yet', 'Analyse something or try a simulation and it will show up here.', '<a class="btn btn-secondary btn-sm" href="#/analyze">Open analyzer</a>');

    var recs = U.list(d.recommended_lessons, 'items');
    document.getElementById('dashRecs').innerHTML = recs.length ? recs.slice(0, 4).map(function (r) {
      var l = B.content.lesson(r.id);
      return '<a class="list-item" href="#/learn" data-lesson="' + U.esc(r.id) + '">' + B.icon(l ? l.icon : 'book-open', 18, 'list-ic info') +
        '<div class="list-main"><strong>' + U.esc(r.title || (l && l.title) || r.id) + '</strong><small>' + U.esc(r.reason || '') + '</small></div>' + B.icon('chevron-right', 18) + '</a>';
    }).join('') : U.emptyState('check-circle', 'You are all caught up', 'You have completed every recommended lesson.');
  }

  B.register('dashboard', {
    title: 'Dashboard',
    init: function (view) {
      view.addEventListener('click', function (e) {
        var a = e.target.closest('[data-lesson]'); if (a) B.pendingLesson = a.getAttribute('data-lesson');
      });
    },
    show: function (view) { B.loadView(view, B.svc.getDashboard, render); }
  });
})();
