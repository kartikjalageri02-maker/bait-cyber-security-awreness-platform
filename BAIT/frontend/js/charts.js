/* Lightweight SVG charts (no library). Colours come from CSS variables. */
(function () {
  'use strict';
  var B = (window.BAIT = window.BAIT || {});

  function levelColor(level) {
    return level === 'high' ? 'var(--high)' : level === 'suspicious' ? 'var(--warn)' : 'var(--low)';
  }
  function scoreColor(score) { // for "good is high" scores
    return score >= 70 ? 'var(--low)' : score >= 40 ? 'var(--warn)' : 'var(--high)';
  }

  // Semi-circular risk gauge (score 0-100, higher = riskier)
  function gauge(score, level) {
    var s = Math.max(0, Math.min(100, Math.round(score)));
    var len = Math.PI * 54; // half circumference, r=54
    var off = len * (1 - s / 100);
    var col = levelColor(level);
    return '<svg class="gauge" viewBox="0 0 140 84" role="img" aria-label="Risk score ' + s + ' out of 100">' +
      '<path class="gauge-track" d="M16 74 A54 54 0 0 1 124 74" fill="none" stroke-width="11" stroke-linecap="round"/>' +
      '<path class="gauge-val" d="M16 74 A54 54 0 0 1 124 74" fill="none" stroke="' + col + '" stroke-width="11" stroke-linecap="round" stroke-dasharray="' + len + '" stroke-dashoffset="' + len + '" data-target="' + off + '"/>' +
      '<text class="gauge-num" x="70" y="62" text-anchor="middle">' + s + '</text>' +
      '<text class="gauge-cap" x="70" y="80" text-anchor="middle">Risk score</text></svg>';
  }

  // Circular progress ring (good = high)
  function ring(value, size) {
    var v = Math.max(0, Math.min(100, Math.round(value)));
    size = size || 84;
    var r = (size - 12) / 2, c = 2 * Math.PI * r, off = c * (1 - v / 100);
    return '<svg class="ring-svg" width="' + size + '" height="' + size + '" viewBox="0 0 ' + size + ' ' + size + '" role="img" aria-label="Score ' + v + ' out of 100">' +
      '<circle class="ring-track" cx="' + size / 2 + '" cy="' + size / 2 + '" r="' + r + '" fill="none" stroke-width="8"/>' +
      '<circle class="ring-val" cx="' + size / 2 + '" cy="' + size / 2 + '" r="' + r + '" fill="none" stroke="' + scoreColor(v) + '" stroke-width="8" stroke-linecap="round" transform="rotate(-90 ' + size / 2 + ' ' + size / 2 + ')" stroke-dasharray="' + c + '" stroke-dashoffset="' + c + '" data-target="' + off + '"/>' +
      '<text x="50%" y="50%" text-anchor="middle" dominant-baseline="central" fill="var(--text)" font-size="' + Math.round(size * 0.27) + '" font-weight="700" font-family="var(--font)">' + v + '</text></svg>';
  }

  // Animate any stroke-dashoffset targets inside a container
  function animate(root) {
    var els = (root || document).querySelectorAll('[data-target]');
    requestAnimationFrame(function () {
      requestAnimationFrame(function () {
        for (var i = 0; i < els.length; i++) {
          els[i].style.strokeDashoffset = els[i].getAttribute('data-target');
          els[i].removeAttribute('data-target');
        }
      });
    });
  }

  // Area/line chart. points: [{label, score}]
  function line(points) {
    if (!points || !points.length) return '';
    var W = 560, H = 230, pl = 36, pr = 14, pt = 14, pb = 30;
    var iw = W - pl - pr, ih = H - pt - pb, n = points.length;
    function x(i) { return pl + (n === 1 ? iw / 2 : (iw * i) / (n - 1)); }
    function y(v) { return pt + ih * (1 - Math.max(0, Math.min(100, v)) / 100); }
    var g = '', i;
    [0, 25, 50, 75, 100].forEach(function (t) {
      g += '<line class="chart-grid" x1="' + pl + '" x2="' + (W - pr) + '" y1="' + y(t) + '" y2="' + y(t) + '"/>' +
        '<text class="chart-axis" x="' + (pl - 8) + '" y="' + (y(t) + 4) + '" text-anchor="end">' + t + '</text>';
    });
    var d = '', dots = '', labels = '';
    for (i = 0; i < n; i++) {
      d += (i ? 'L' : 'M') + x(i).toFixed(1) + ' ' + y(points[i].score).toFixed(1) + ' ';
      dots += '<circle class="chart-dot" cx="' + x(i).toFixed(1) + '" cy="' + y(points[i].score).toFixed(1) + '" r="4"><title>' + B.util.esc(points[i].label) + ': ' + points[i].score + '</title></circle>';
      labels += '<text class="chart-axis" x="' + x(i).toFixed(1) + '" y="' + (H - 8) + '" text-anchor="middle">' + B.util.esc(points[i].label) + '</text>';
    }
    var area = n > 1 ? '<path class="chart-area" d="' + d + 'L' + x(n - 1) + ' ' + y(0) + ' L' + x(0) + ' ' + y(0) + ' Z"/>' : '';
    return '<svg viewBox="0 0 ' + W + ' ' + H + '" role="img" aria-label="Awareness score trend chart">' + g + area +
      '<path class="chart-line" d="' + d + '"/>' + dots + labels + '</svg>';
  }

  // Horizontal accuracy bars. rows: [{name, accuracy (0-100|null), answered}]
  function bars(rows) {
    return rows.map(function (r) {
      var has = r.accuracy !== null && r.accuracy !== undefined && r.answered !== 0;
      var cls = !has ? 'none' : r.accuracy >= 70 ? '' : r.accuracy >= 40 ? 'warn' : 'high';
      return '<div class="bar-row"><span class="name" title="' + B.util.esc(r.name) + '">' + B.util.esc(r.name) + '</span>' +
        '<div class="bar-track" role="img" aria-label="' + B.util.esc(r.name) + ' accuracy ' + (has ? Math.round(r.accuracy) + ' percent' : 'not attempted') + '"><div class="bar-fill ' + cls + '" style="width:' + (has ? Math.round(r.accuracy) : 0) + '%"></div></div>' +
        '<span class="bar-val">' + (has ? Math.round(r.accuracy) + '%' : '–') + '</span></div>';
    }).join('');
  }

  B.charts = { gauge: gauge, ring: ring, line: line, bars: bars, animate: animate, levelColor: levelColor, scoreColor: scoreColor };
})();
