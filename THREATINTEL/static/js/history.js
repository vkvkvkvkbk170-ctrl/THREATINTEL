/* Scan history: search, filter, sort, page, view, delete, export. */
(function () {
  'use strict';
  var T = window.TI;
  var form = document.getElementById('filters');
  var rows = document.getElementById('rows');
  var detail = document.getElementById('detail');
  var state = { page: 1, pages: 1 };

  function query(extra) {
    var p = new URLSearchParams();
    new FormData(form).forEach(function (v, k) { if (v) p.set(k, v); });
    Object.keys(extra || {}).forEach(function (k) { p.set(k, extra[k]); });
    return p.toString();
  }

  function updateExports() {
    var q = query();
    document.getElementById('export-csv').href = '/api/history/export' + (q ? '?' + q : '');
    document.getElementById('export-json').href = '/api/history/export?' + query({ format: 'json' });
  }

  async function load() {
    var res = await T.api('/api/history?' + query({ page: state.page }));
    rows.replaceChildren();
    if (!res.ok) { rows.append(T.el('tr', {}, T.el('td', { colspan: 10, class: 'muted', text: res.data.error || 'Could not load history.' }))); return; }
    var d = res.data;
    state.pages = d.pages;
    document.getElementById('count').textContent = d.total + ' scan(s) match';
    document.getElementById('page-info').textContent = 'Page ' + d.page + ' of ' + d.pages;
    document.getElementById('prev').disabled = d.page <= 1;
    document.getElementById('next').disabled = d.page >= d.pages;
    if (!d.rows.length) {
      rows.append(T.el('tr', {}, T.el('td', { colspan: 10, class: 'muted', text: d.total === 0 && !query() ? 'No scans have been run yet.' : 'No scans match these filters.' })));
    }
    d.rows.forEach(function (r) {
      var view = T.el('button', { class: 'link-button', type: 'button', text: 'View' });
      view.addEventListener('click', function () { openScan(r.id); });
      var del = T.el('button', { class: 'link-button danger', type: 'button', text: 'Delete' });
      del.addEventListener('click', function () { removeScan(r.id); });
      rows.append(T.el('tr', {},
        T.el('td', { text: r.id }), T.el('td', { text: r.scan_type }), T.el('td', { class: 'clip', title: r.subject, text: r.subject }),
        T.el('td', { class: 'clip mono', text: r.sha256 ? r.sha256.slice(0, 16) + '...' : '-' }),
        T.el('td', {}, T.el('span', { class: 'badge cls-' + r.classification, text: r.classification })),
        T.el('td', { text: r.detection_count + ' / ' + r.engine_total }), T.el('td', { class: 'clip', text: r.scan_engine }),
        T.el('td', {}, T.statusBadge(r.analysis_status)), T.el('td', { class: 'muted', text: r.created_at }),
        T.el('td', {}, view, del, T.el('a', { class: 'link-button', href: '/api/report/' + r.id, text: 'PDF' }))));
    });
    updateExports();
  }

  async function openScan(id) {
    var res = await T.api('/api/scan/' + id);
    detail.replaceChildren();
    if (!res.ok) { detail.append(T.el('div', { class: 'banner bad', text: res.data.error || 'Could not load that scan.' })); return; }
    detail.append(T.renderResult(res.data));
    detail.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  async function removeScan(id) {
    if (!window.confirm('Delete scan #' + id + '? This cannot be undone.')) return;
    var res = await T.api('/api/scan/' + id, { method: 'DELETE' });
    if (!res.ok) { window.alert(res.data.error || 'Could not delete the scan.'); return; }
    detail.replaceChildren();
    load();
  }

  form.addEventListener('submit', function (e) { e.preventDefault(); state.page = 1; load(); });
  form.addEventListener('change', function () { state.page = 1; load(); });
  var timer;
  form.querySelector('input[name=q]').addEventListener('input', function () { clearTimeout(timer); timer = setTimeout(function () { state.page = 1; load(); }, 300); });
  document.getElementById('prev').addEventListener('click', function () { if (state.page > 1) { state.page--; load(); } });
  document.getElementById('next').addEventListener('click', function () { if (state.page < state.pages) { state.page++; load(); } });
  document.getElementById('clear-all').addEventListener('click', async function () {
    if (!window.confirm('Delete the ENTIRE scan history? This cannot be undone.')) return;
    var res = await T.api('/api/history', { method: 'DELETE' });
    if (!res.ok) { window.alert(res.data.error || 'Could not delete the history.'); return; }
    detail.replaceChildren();
    load();
  });

  load();
  var open = new URLSearchParams(location.search).get('open');
  if (open && /^\d+$/.test(open)) openScan(open);
})();
