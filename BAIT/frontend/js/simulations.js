/* Scam Simulation Center: category browser, question player, feedback, summary. */
(function () {
  'use strict';
  var B = window.BAIT, U = B.util;
  var view, scenarios = [], stats = { points: 0, answered: 0, correct: 0 }, round = null;
  var KEYS = ['A', 'B', 'C', 'D', 'E'];

  function $(id) { return document.getElementById(id); }
  function chIcon(ch) {
    var c = String(ch || '').toLowerCase();
    return /sms|whatsapp|telegram|chat/.test(c) ? 'message-square' : /mail/.test(c) ? 'mail' : /web|site|page/.test(c) ? 'globe' : /call|phone|video/.test(c) ? 'phone' : /upi|app/.test(c) ? 'smartphone' : /qr/.test(c) ? 'qr-code' : 'file-text';
  }
  function catOf(id) { return B.content.category(id) || { id: id, name: 'General', icon: 'shield', blurb: '' }; }

  function computeStats(d) {
    var s = d.stats || {};
    var answered = scenarios.filter(function (x) { return x.answered; }), ok = answered.filter(function (x) { return x.correct; });
    stats = {
      points: s.points !== undefined ? s.points : ok.reduce(function (t, x) { return t + (x.points || 0); }, 0),
      answered: s.answered !== undefined ? s.answered : answered.length,
      correct: s.correct !== undefined ? s.correct : ok.length
    };
  }

  /* ---------- Browse ---------- */
  function renderBrowse() {
    round = null;
    $('simPlayer').hidden = true; $('simPlayer').innerHTML = ''; $('simBrowse').hidden = false;
    var acc = stats.answered ? Math.round((stats.correct / stats.answered) * 100) : 0;
    $('simStats').innerHTML =
      '<div class="card stat"><div class="stat-top"><span>Points earned</span>' + B.icon('award', 18, 'teal') + '</div><div class="stat-value">' + stats.points + '</div></div>' +
      '<div class="card stat"><div class="stat-top"><span>Completed</span>' + B.icon('check-circle', 18) + '</div><div class="stat-value">' + stats.answered + '<small>/ ' + scenarios.length + '</small></div></div>' +
      '<div class="card stat"><div class="stat-top"><span>Accuracy</span>' + B.icon('target', 18, 'warn') + '</div><div class="stat-value">' + (stats.answered ? acc + '<small>%</small>' : '–') + '</div></div>';

    var cards = B.content.categories.map(function (c) { return { id: c.id, name: c.name, icon: c.icon, blurb: c.blurb }; });
    cards.unshift({ id: 'all', name: 'Mixed challenge', icon: 'sparkles', blurb: 'A random mix from every category.' });
    $('simCategories').innerHTML = cards.map(function (c) {
      var items = c.id === 'all' ? scenarios : scenarios.filter(function (s) { return s.category === c.id; });
      var done = items.filter(function (s) { return s.answered; }).length, pct = items.length ? Math.round((done / items.length) * 100) : 0;
      var dis = !items.length;
      return '<button type="button" class="card cat-card" data-cat="' + c.id + '"' + (dis ? ' disabled style="opacity:.55;cursor:not-allowed"' : '') + '>' +
        B.icon(c.icon, 22, 'quick-ic' + (c.id === 'all' ? ' teal' : '')) + '<div><h3>' + U.esc(c.name) + '</h3><p>' + U.esc(c.blurb) + '</p></div>' +
        '<div class="progress" role="progressbar" aria-valuenow="' + pct + '" aria-valuemin="0" aria-valuemax="100"><span style="width:' + pct + '%"></span></div>' +
        '<div class="cat-foot"><span>' + (dis ? 'No scenarios yet' : done + ' of ' + items.length + ' done') + '</span><span>' + (dis ? '' : (done === items.length ? 'Review' : done ? 'Continue' : 'Start')) + '</span></div></button>';
    }).join('');
  }

  /* ---------- Player ---------- */
  function start(catId) {
    var pool = (catId === 'all' ? scenarios.slice() : scenarios.filter(function (s) { return s.category === catId; }));
    if (catId === 'all') pool.sort(function () { return Math.random() - 0.5; }).splice(8);
    pool.sort(function (a, b) { return (a.answered ? 1 : 0) - (b.answered ? 1 : 0); });
    round = { cat: catId, queue: pool, i: 0, correct: 0, points: 0, locked: false };
    $('simBrowse').hidden = true; $('simPlayer').hidden = false; window.scrollTo(0, 0);
    renderQuestion();
  }

  function head(extra) {
    var name = round.cat === 'all' ? 'Mixed challenge' : catOf(round.cat).name;
    return '<div class="sim-head"><button class="btn btn-ghost btn-sm" type="button" id="simBack">' + B.icons.svg('arrow-left', 16) + 'Categories</button><h2>' + U.esc(name) + '</h2><span class="points-pill" id="roundPts">' + round.points + ' pts this round</span></div>' + (extra || '');
  }

  function renderQuestion() {
    var s = round.queue[round.i], n = round.queue.length, pct = Math.round((round.i / n) * 100);
    var c = catOf(s.category);
    $('simPlayer').innerHTML = head(
      '<div class="sim-meta"><span>Question ' + (round.i + 1) + ' of ' + n + '</span><div class="progress" role="progressbar" aria-valuenow="' + pct + '" aria-valuemin="0" aria-valuemax="100"><span style="width:' + pct + '%"></span></div></div>') +
      '<div class="sim-grid"><article class="card scenario"><div class="scenario-tag"><span class="badge badge-info">' + U.esc(c.name) + '</span><span class="badge badge-neutral">' + U.esc(s.difficulty || 'standard') + '</span><span class="badge badge-teal">+' + (s.points || 10) + ' pts</span></div>' +
      '<div class="mock"><div class="mock-bar"><span class="row">' + B.icons.svg(chIcon(s.channel), 16) + '<strong>' + U.esc(s.sender || s.channel || 'Unknown sender') + '</strong></span><span>' + U.esc(s.channel || '') + '</span></div>' +
      '<div class="mock-body">' + U.esc(s.body || s.content || '') + (s.link ? '<span class="mock-link">' + U.esc(s.link) + '</span>' : '') + '</div>' +
      (s.note ? '<div class="mock-note">' + U.esc(s.note) + '</div>' : '') + '</div>' +
      '<p class="question">' + U.esc(s.question || 'Is this legitimate or a scam?') + '</p>' +
      '<div class="options" role="group" aria-label="Answer choices">' + (s.options || []).map(function (o, i) {
        return '<button type="button" class="option" data-opt="' + U.esc(o.id) + '"><span class="key">' + (KEYS[i] || i + 1) + '</span><span>' + U.esc(o.text) + '</span></button>';
      }).join('') + '</div></article>' +
      '<aside class="card feedback empty" id="simFeedback" aria-live="polite">' + B.icon('lightbulb', 26) + '<h3 style="margin:10px 0 6px">Think before you choose</h3><p class="small">Ask: who sent this, what do they want, and what happens if I wait? Then pick an answer to see the explanation.</p></aside></div>';
    round.locked = false;
  }

  function answer(btn) {
    if (round.locked) return; round.locked = true;
    var s = round.queue[round.i], optId = btn.getAttribute('data-opt'), opts = U.$$('.option', $('simPlayer'));
    opts.forEach(function (o) { o.disabled = true; });
    btn.style.opacity = '.7';
    B.svc.submitSimulationAnswer(s.id, optId).then(function (res) {
      var correct = !!res.correct, awarded = res.points_awarded || 0, was = s.answered;
      opts.forEach(function (o) {
        var id = o.getAttribute('data-opt'); o.style.opacity = '';
        if (id === res.correct_option_id) o.classList.add('correct');
        else if (id === optId) o.classList.add('wrong');
        else o.classList.add('dim');
      });
      if (!was) { s.answered = true; s.correct = correct; stats.answered++; if (correct) stats.correct++; }
      stats.points += awarded; round.points += awarded; if (correct) round.correct++;
      $('roundPts').textContent = round.points + ' pts this round';
      var last = round.i === round.queue.length - 1, fb = $('simFeedback');
      fb.className = 'card feedback';
      fb.innerHTML = '<div class="fb-head ' + (correct ? 'ok' : 'no') + '">' + B.icon(correct ? 'check-circle' : 'x-circle', 22) + '<h3>' + (correct ? 'Correct' : 'Not quite') + '</h3>' +
        (awarded ? '<span class="points-pill">+' + awarded + ' pts</span>' : '') + '</div>' +
        '<p class="explain">' + U.esc(res.explanation || '') + '</p>' +
        (res.already_answered || (was && !awarded) ? '<p class="hint">You already completed this scenario earlier, so no extra points were added.</p>' : '') +
        '<div class="actions"><button class="btn btn-primary" type="button" id="simNext">' + (last ? 'See results' : 'Next scenario') + B.icons.svg('arrow-right', 16) + '</button></div>';
      fb.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
      U.$('#simNext', fb).focus({ preventScroll: true });
    }).catch(function (err) {
      round.locked = false; btn.style.opacity = '';
      opts.forEach(function (o) { o.disabled = false; });
      var fb = $('simFeedback'); fb.className = 'card feedback';
      fb.innerHTML = '<div class="alert alert-error" role="alert">' + B.icons.svg('alert-triangle', 18) + '<span>' + U.esc(err.message || 'Could not submit your answer.') + ' Choose an option to try again.</span></div>';
    });
  }

  function renderSummary() {
    var n = round.queue.length, acc = Math.round((round.correct / n) * 100);
    var msg = acc >= 80 ? 'Excellent instincts. Keep it up.' : acc >= 50 ? 'Good progress. Review the explanations you missed.' : 'Every scam you miss here is one you will catch for real. Try the matching lesson.';
    var cat = round.cat === 'all' ? null : catOf(round.cat);
    $('simPlayer').innerHTML = head() + '<article class="card summary">' + B.icon('award', 34, 'quick-ic') + '<h2>Round complete</h2><p class="muted">' + msg + '</p>' +
      '<div class="stat-row"><div class="card stat"><div class="stat-top"><span>Correct</span></div><div class="stat-value">' + round.correct + '<small>/ ' + n + '</small></div></div>' +
      '<div class="card stat"><div class="stat-top"><span>Accuracy</span></div><div class="stat-value">' + acc + '<small>%</small></div></div>' +
      '<div class="card stat"><div class="stat-top"><span>Points</span></div><div class="stat-value">' + round.points + '</div></div></div>' +
      '<div class="actions" style="justify-content:center"><button class="btn btn-primary" type="button" id="simDone">Choose another category</button>' +
      (cat ? '<a class="btn btn-secondary" href="#/learn" id="simLesson" data-lesson="' + U.esc(cat.lesson) + '">Read the related lesson</a>' : '<a class="btn btn-secondary" href="#/progress">View my progress</a>') + '</div></article>';
    $('roundPts').hidden = true;
  }

  B.register('simulations', {
    title: 'Simulations',
    init: function (v) {
      view = v;
      $('simCategories').addEventListener('click', function (e) { var b = e.target.closest('[data-cat]'); if (b && !b.disabled) start(b.getAttribute('data-cat')); });
      $('simPlayer').addEventListener('click', function (e) {
        var t = e.target;
        if (t.closest('#simBack') || t.closest('#simDone')) { renderBrowse(); return; }
        var lesson = t.closest('#simLesson'); if (lesson) { B.pendingLesson = lesson.getAttribute('data-lesson'); return; }
        if (t.closest('#simNext')) { round.i++; if (round.i >= round.queue.length) renderSummary(); else renderQuestion(); window.scrollTo(0, 0); return; }
        var o = t.closest('.option'); if (o && !o.disabled) answer(o);
      });
    },
    show: function () {
      B.loadView(view, B.svc.getSimulations, function (d) { scenarios = U.list(d, 'scenarios'); computeStats(d); renderBrowse(); });
    }
  });
})();
