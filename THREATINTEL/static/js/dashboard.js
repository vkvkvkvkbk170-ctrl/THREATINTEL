/* Charts use real numbers from /api/dashboard/stats. If Chart.js was not downloaded, simple bars are drawn instead. */
(function () {
  'use strict';
  var T = window.TI;
  var COLORS = { MALICIOUS: '#ef4444', SUSPICIOUS: '#f59e0b', CLEAN: '#22c55e', UNKNOWN: '#94a3b8', ERROR: '#c084fc' };
  var TYPE_COLOR = '#4f9cff';

  function lastDays(n) {
    var days = [];
    var now = new Date();
    for (var i = n - 1; i >= 0; i--) {
      var d = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() - i));
      days.push(d.toISOString().slice(0, 10));
    }
    return days;
  }

  function fallbackBars(boxId, rows) {
    var box = document.getElementById(boxId);
    box.replaceChildren();
    var max = Math.max.apply(null, rows.map(function (r) { return r.value; }).concat([1]));
    var wrap = T.el('div', { class: 'bars' });
    rows.forEach(function (r) {
      var fill = T.el('span', { class: 'fill' });
      fill.style.width = Math.max(r.value ? 2 : 0, (r.value / max) * 100) + '%';
      fill.style.background = r.color;
      wrap.append(T.el('div', { class: 'bar-row' }, T.el('span', { text: r.label }), T.el('div', { class: 'track' }, fill), T.el('span', { text: r.value })));
    });
    box.append(wrap);
  }

  async function init() {
    var res = await T.api('/api/dashboard/stats');
    if (!res.ok) return;
    var s = res.data;
    var classes = Object.keys(COLORS);
    var types = ['file', 'application', 'url', 'hash', 'email'];
    var days = lastDays(14);
    var series = {};
    classes.forEach(function (c) { series[c] = days.map(function () { return 0; }); });
    s.history.forEach(function (h) {
      var i = days.indexOf(h.day);
      if (i !== -1 && series[h.classification]) series[h.classification][i] = h.count;
    });

    if (typeof Chart === 'undefined') {
      fallbackBars('box-class', classes.map(function (c) { return { label: c, value: s.by_class[c], color: COLORS[c] }; }));
      fallbackBars('box-type', types.map(function (t) { return { label: t, value: s.by_type[t], color: TYPE_COLOR }; }));
      fallbackBars('box-history', days.map(function (d, i) {
        var total = classes.reduce(function (a, c) { return a + series[c][i]; }, 0);
        return { label: d.slice(5), value: total, color: TYPE_COLOR };
      }));
      return;
    }
    Chart.defaults.color = '#94a3b8';
    Chart.defaults.borderColor = '#243449';
    var common = { responsive: true, maintainAspectRatio: false };
    new Chart(document.getElementById('chart-class'), {
      type: 'doughnut',
      data: { labels: classes, datasets: [{ data: classes.map(function (c) { return s.by_class[c]; }), backgroundColor: classes.map(function (c) { return COLORS[c]; }), borderColor: '#111a25' }] },
      options: Object.assign({}, common, { plugins: { legend: { position: 'bottom' } } })
    });
    new Chart(document.getElementById('chart-type'), {
      type: 'bar',
      data: { labels: types, datasets: [{ label: 'Scans', data: types.map(function (t) { return s.by_type[t]; }), backgroundColor: TYPE_COLOR }] },
      options: Object.assign({}, common, { plugins: { legend: { display: false } }, scales: { y: { beginAtZero: true, ticks: { precision: 0 } } } })
    });
    new Chart(document.getElementById('chart-history'), {
      type: 'bar',
      data: { labels: days.map(function (d) { return d.slice(5); }), datasets: classes.map(function (c) { return { label: c, data: series[c], backgroundColor: COLORS[c], stack: 's' }; }) },
      options: Object.assign({}, common, { plugins: { legend: { position: 'bottom' } }, scales: { x: { stacked: true }, y: { stacked: true, beginAtZero: true, ticks: { precision: 0 } } } })
    });
  }
  init();
})();
