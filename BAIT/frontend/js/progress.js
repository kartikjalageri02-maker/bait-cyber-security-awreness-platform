/* My Progress view. */
(function () {
  'use strict';
  var B = window.BAIT, U = B.util;

  function stat(icon, cls, label, value, sub) {
    return '<article class="card stat"><div class="stat-top"><span>' + label + '</span>' + B.icon(icon, 18, cls) + '</div><div class="stat-value">' + value + '</div><div class="stat-sub">' + sub + '</div></article>';
  }
  function lessonRow(id, title, reason, cls) {
    var l = B.content.lesson(id);
    return '<a class="list-item" href="#/learn" data-lesson="' + U.esc(id) + '">' + B.icon(l ? l.icon : 'book-open', 18, 'list-ic ' + (cls || 'info')) +
      '<div class="list-main"><strong>' + U.esc(title || (l && l.title) || id) + '</strong><small>' + U.esc(reason || '') + '</small></div>' + B.icon('chevron-right', 18) + '</a>';
  }

  function render(d) {
    var score = Math.round(d.awareness_score || 0);
    var answered = d.simulations_completed || 0, acc = Math.round(d.simulation_accuracy || 0);
    var lc = d.lessons_completed || 0, lt = d.lessons_total || B.content.lessons.length;

    document.getElementById('progStats').innerHTML =
      '<article class="card stat"><div class="stat-top"><span>Awareness score</span>' + B.icon('shield-check', 18) + '</div><div class="stat-ring">' + B.charts.ring(score, 84) + '<div class="stat-sub">out of 100</div></div></article>' +
      stat('target', 'teal', 'Simulation accuracy', answered ? acc + '<small>%</small>' : '–', answered + ' scenario' + (answered === 1 ? '' : 's') + ' completed') +
      stat('graduation-cap', '', 'Lessons completed', lc + '<small>/ ' + lt + '</small>', Math.round((lc / lt) * 100) + '% of the curriculum') +
      stat('award', 'warn', 'Points earned', d.points !== undefined ? d.points : '–', 'From simulations');

    var trend = d.trend || [];
    document.getElementById('trendChart').innerHTML = trend.length ? B.charts.line(trend) : U.emptyState('trending-up', 'No trend yet', 'Your score history appears here after a few sessions.');

    var cats = (d.categories || []).map(function (c) {
      var meta = B.content.category(c.id);
      return { id: c.id, name: c.name || (meta && meta.name) || c.id, accuracy: c.accuracy, answered: c.answered === undefined ? (c.accuracy === null ? 0 : 1) : c.answered };
    });
    document.getElementById('catChart').innerHTML = cats.length ? B.charts.bars(cats) + '<p class="hint">Categories you have not attempted show a dash.</p>' : U.emptyState('target', 'No category data', 'Complete simulations to see accuracy by category.');

    var weak = cats.filter(function (c) { return c.answered > 0 && c.accuracy !== null && c.accuracy < 70; }).sort(function (a, b) { return a.accuracy - b.accuracy; });
    var w = document.getElementById('weakList');
    if (weak.length) {
      w.innerHTML = weak.map(function (c) {
        var meta = B.content.category(c.id);
        return lessonRow(meta ? meta.lesson : '', c.name, Math.round(c.accuracy) + '% accuracy. Review the related lesson.', c.accuracy < 40 ? 'high' : 'suspicious');
      }).join('');
    } else if (!cats.some(function (c) { return c.answered > 0; })) {
      w.innerHTML = U.emptyState('target', 'Nothing to assess yet', 'Complete a few simulations and BAIT will highlight where to improve.', '<a class="btn btn-secondary btn-sm" href="#/simulations">Start a simulation</a>');
    } else {
      w.innerHTML = U.emptyState('check-circle', 'No weak areas', 'You scored 70% or better in every category you attempted.');
    }

    var recs = U.list(d.recommended_lessons, 'items'), r = document.getElementById('progRecs');
    r.innerHTML = recs.length ? recs.map(function (x) { return lessonRow(x.id, x.title, x.reason); }).join('') : U.emptyState('check-circle', 'All caught up', 'You have completed every lesson.');
  }

  B.register('progress', {
    title: 'My Progress',
    init: function (v) { v.addEventListener('click', function (e) { var a = e.target.closest('[data-lesson]'); if (a) B.pendingLesson = a.getAttribute('data-lesson'); }); },
    show: function (v) { B.loadView(v, B.svc.getProgress, render); }
  });
})();
