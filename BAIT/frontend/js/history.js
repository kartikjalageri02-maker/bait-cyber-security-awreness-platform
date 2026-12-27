/* Analysis History view with filters, search and a details modal. */
(function () {
  'use strict';
  var B = window.BAIT, U = B.util;
  var items = [], filter = 'all', query = '';
  var TYPE = { message: ['message-square', 'Message'], url: ['link', 'URL'], screenshot: ['image', 'Screenshot'] };
  var FILTERS = [['all', 'All'], ['low', 'Low risk'], ['suspicious', 'Suspicious'], ['high', 'High risk']];

  function lvl(i) { var l = String(i.risk_level || '').toLowerCase(); return l === 'medium' ? 'suspicious' : l; }

  function renderFilters() {
    document.getElementById('histFilters').innerHTML = FILTERS.map(function (f) {
      var n = f[0] === 'all' ? items.length : items.filter(function (i) { return lvl(i) === f[0]; }).length;
      return '<button type="button" class="chip' + (filter === f[0] ? ' active' : '') + '" aria-pressed="' + (filter === f[0]) + '" data-f="' + f[0] + '">' + f[1] + ' (' + n + ')</button>';
    }).join('');
  }

  function renderList() {
    var q = query.toLowerCase();
    var shown = items.filter(function (i) { return (filter === 'all' || lvl(i) === filter) && (!q || String(i.summary || '').toLowerCase().indexOf(q) !== -1); });
    var host = document.getElementById('histList');
    if (!items.length) { host.innerHTML = '<div class="card">' + U.emptyState('history', 'No analyses yet', 'Content you analyse will be saved here so you can review it later.', '<a class="btn btn-primary btn-sm" href="#/analyze">Analyse something</a>') + '</div>'; return; }
    if (!shown.length) { host.innerHTML = '<div class="card">' + U.emptyState('search', 'No matches', 'Try a different filter or search term.') + '</div>'; return; }
    host.innerHTML = shown.map(function (i) {
      var t = TYPE[i.type] || ['file-text', 'Analysis'], l = lvl(i);
      return '<article class="card hist-item">' + B.icon(t[0], 18, 'list-ic ' + l) +
        '<div class="list-main"><strong>' + U.esc(i.summary || 'Untitled analysis') + '</strong><small>' + t[1] + ' · ' + U.fmtDateTime(i.created_at) + (i.risk_score !== undefined ? ' · score ' + Math.round(i.risk_score) : '') + '</small></div>' +
        U.riskBadge(l) + '<button class="btn btn-secondary btn-sm" type="button" data-id="' + U.esc(i.id) + '">View details</button></article>';
    }).join('');
  }

  function openDetails(id) {
    var item = items.filter(function (i) { return String(i.id) === String(id); })[0] || {};
    var m = B.modal({ title: 'Analysis details', wide: true, body: '<div class="skel-grid"><div class="skeleton tall"></div></div>', foot: '<button class="btn btn-secondary" type="button" data-close>Close</button>' });
    var body = U.$('.modal-body', m.el);
    B.svc.getHistoryItem(id).then(function (res) {
      var r = res && res.result ? res.result : res;
      var input = (res && (res.input_text || res.text || res.url || res.input)) || item.summary || '';
      body.innerHTML = (input ? '<div class="res-section"><h3 style="display:flex;gap:8px;align-items:center;font-size:.78rem;letter-spacing:.07em;text-transform:uppercase;color:var(--muted);margin-bottom:10px">' + B.icons.svg('file-text', 15) + 'Analysed content</h3><div class="example-box"><span class="mono" style="margin:0">' + U.esc(input) + '</span></div></div>' : '') +
        '<div style="margin:0 -22px -4px">' + B.resultHTML(Object.assign({ kind: item.type, created_at: item.created_at, risk_level: item.risk_level, risk_score: item.risk_score }, r)) + '</div>';
      B.charts.animate(body);
    }).catch(function (err) {
      body.innerHTML = U.errorState(err);
      var retry = U.$('[data-retry]', body); if (retry) retry.addEventListener('click', function () { m.close(); openDetails(id); });
      var demo = U.$('[data-demo]', body); if (demo) demo.addEventListener('click', B.startDemo);
    });
  }

  B.register('history', {
    title: 'History',
    init: function (v) {
      document.getElementById('histFilters').addEventListener('click', function (e) { var b = e.target.closest('[data-f]'); if (!b) return; filter = b.getAttribute('data-f'); renderFilters(); renderList(); });
      document.getElementById('histSearch').addEventListener('input', function (e) { query = e.target.value.trim(); renderList(); });
      document.getElementById('histList').addEventListener('click', function (e) { var b = e.target.closest('[data-id]'); if (b) openDetails(b.getAttribute('data-id')); });
    },
    show: function (v) {
      B.loadView(v, B.svc.getHistory, function (d) {
        items = U.list(d, 'items').slice().sort(function (a, b) { return new Date(b.created_at) - new Date(a.created_at); });
        renderFilters(); renderList();
      });
    }
  });
})();
