/* Shared helpers. All dynamic content is inserted with textContent / createElement (never innerHTML), so scan data can never run as code. */
(function () {
  'use strict';
  var meta = document.querySelector('meta[name="csrf-token"]');
  var csrf = meta ? meta.content : '';

  function add(node, kid) {
    if (kid === null || kid === undefined || kid === false) return;
    if (Array.isArray(kid)) { kid.forEach(function (k) { add(node, k); }); return; }
    node.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
  }

  function el(tag, attrs) {
    var node = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (k) {
      var v = attrs[k];
      if (v === null || v === undefined || v === false) return;
      if (k === 'class') node.className = v;
      else if (k === 'text') node.textContent = v;
      else node.setAttribute(k, v === true ? '' : v);
    });
    for (var i = 2; i < arguments.length; i++) {
      var kid = arguments[i];
      add(node, kid);
    }
    return node;
  }

  async function api(url, opts) {
    opts = opts || {};
    var headers = { 'X-CSRFToken': csrf };
    var body;
    if (opts.form) body = opts.form;
    else if (opts.json !== undefined) { headers['Content-Type'] = 'application/json'; body = JSON.stringify(opts.json); }
    try {
      var r = await fetch(url, { method: opts.method || 'GET', headers: headers, body: body, credentials: 'same-origin' });
      var type = r.headers.get('content-type') || '';
      var data = type.indexOf('json') !== -1 ? await r.json() : {};
      return { ok: r.ok, status: r.status, data: data };
    } catch (e) {
      return { ok: false, status: 0, data: { error: 'Could not reach the server. Is the THREATINTEL terminal still running?' } };
    }
  }

  function badge(text, cls) { return el('span', { class: 'badge ' + (cls || ''), text: text }); }

  function statusBadge(s) {
    var cls = s === 'OK' || s === 'COMPLETED' || s === 'CONFIGURED' || s === 'VALID' ? 'ok'
      : (s === 'FAILED' || s === 'BLOCKED' || s === 'API_ERROR' || s === 'INVALID' ? 'fail' : 'warn');
    return badge(s, cls);
  }

  function valueNode(v) {
    var text = v === null || v === undefined || v === '' ? '-' : String(v);
    if (/^https:\/\/www\.virustotal\.com\/gui\//.test(text)) {
      return el('a', { href: text, target: '_blank', rel: 'noopener noreferrer', text: 'Open on VirusTotal' });
    }
    if (/^[0-9a-f]{32,64}$/.test(text)) return el('span', { class: 'mono', text: text });
    return document.createTextNode(text);
  }

  function kvTable(rows) {
    var t = el('table', { class: 'kv' });
    var body = el('tbody');
    rows.forEach(function (r) { body.append(el('tr', {}, el('th', { text: r[0] }), el('td', {}, valueNode(r[1])))); });
    t.append(body);
    return t;
  }

  function simpleTable(head, rows) {
    var thead = el('thead', {}, el('tr', {}, head.map(function (h) { return el('th', { text: h }); })));
    var body = el('tbody');
    rows.forEach(function (cells) { body.append(el('tr', {}, cells.map(function (c) { return el('td', {}, c); }))); });
    return el('table', {}, thead, body);
  }

  function card(title, content) {
    var c = el('div', { class: 'card' });
    if (title) c.append(el('h3', { text: title }));
    c.append(content);
    return c;
  }

  function renderResult(r) {
    var box = el('div');
    var cls = r.classification || 'UNKNOWN';
    var head = el('div', { class: 'result-head' },
      el('div', { class: 'big-class cls-' + cls, text: cls }),
      el('div', { class: 'meta' },
        el('div', { text: r.summary || '' }),
        el('div', { class: 'muted small' }, 'Scan #' + (r.scan_id || '?') + ' - ' + (r.scan_type || '') + ' - ' + (r.timestamp || '') + ' UTC')),
      el('div', {}, statusBadge(r.analysis_status || 'COMPLETED'),
        el('div', { class: 'muted small', text: (r.detection_count || 0) + ' of ' + (r.engine_total || 0) + ' engines detected' })));
    box.append(head);

    (r.warnings || []).length && box.append(el('div', { class: 'banner warn warn-box' },
      el('strong', { text: 'Notes and limitations' }), el('ul', {}, r.warnings.map(function (w) { return el('li', { text: w }); }))));

    (r.sections || []).forEach(function (s) { box.append(card(s.title, kvTable(s.rows || []))); });

    if ((r.indicators || []).length) {
      var list = el('ul', { class: 'indicators' });
      r.indicators.forEach(function (i) {
        var sev = i.severity === 'high' ? 'high' : (i.severity === 'medium' ? 'medium' : 'low');
        list.append(el('li', {}, badge(i.severity.toUpperCase(), sev), el('span', { text: i.text })));
      });
      box.append(card('Suspicious indicators (static analysis)', list));
    } else if (r.indicators) {
      box.append(card('Suspicious indicators (static analysis)', el('p', { class: 'muted', text: 'None found. This does not prove the item is safe.' })));
    }

    if ((r.engines || []).length) {
      box.append(card('Detection engines', simpleTable(['Engine', 'Status', 'Verdict', 'Detail'], r.engines.map(function (e) {
        return [e.engine, statusBadge(e.status), e.verdict || '-', e.detail || ''];
      }))));
    }
    if ((r.detections || []).length) {
      box.append(card('VirusTotal detections', simpleTable(['Engine', 'Category', 'Result'], r.detections.map(function (d) {
        return [d.engine || '', d.category || '', d.result || '-'];
      }))));
    }
    if (r.scan_id) {
      box.append(el('div', { class: 'actions' },
        el('a', { class: 'button', href: '/api/report/' + r.scan_id, text: 'Download PDF report' }),
        el('a', { class: 'button secondary', href: '/history?open=' + r.scan_id, text: 'Open in history' })));
    }
    box.append(el('p', { class: 'disclaimer', text: r.limitations || '' }));
    return box;
  }

  function setupScanForms() {
    document.querySelectorAll('form.scan-form').forEach(function (form) {
      var progress = document.getElementById('progress');
      var errBox = document.getElementById('error');
      var out = document.getElementById('result');
      var kind = form.dataset.kind;

      form.addEventListener('submit', async function (ev) {
        ev.preventDefault();
        errBox.hidden = true; out.hidden = true; out.replaceChildren();
        var btn = form.querySelector('button[type=submit]');
        var res;
        if (kind === 'upload') {
          var input = form.querySelector('input[type=file]');
          if (!input.files.length) { return showError('Choose a file first.'); }
          var limit = Number(form.dataset.maxMb) * 1048576;
          if (input.files[0].size > limit) { return showError('That file is larger than the ' + form.dataset.maxMb + ' MB limit.'); }
          var fd = new FormData();
          fd.append('file', input.files[0]);
          start(btn, 'Analysing file...');
          res = await api(form.dataset.endpoint, { method: 'POST', form: fd });
        } else {
          var field = form.querySelector('input[type=text], textarea');
          var value = field.value.trim();
          if (!value) { return showError(kind === 'hash' ? 'Paste a hash first.' : (kind === 'email' ? 'Paste the email first.' : 'Enter a URL first.')); }
          var payload = {}; payload[field.name] = value;
          start(btn, kind === 'url' ? 'Checking the address, certificate and redirects...' : (kind === 'email' ? 'Analysing the email...' : 'Looking up the hash...'));
          res = await api(form.dataset.endpoint, { method: 'POST', json: payload });
        }
        progress.hidden = true; btn.disabled = false;
        if (!res.ok) { return showError(res.data.error || ('The request failed (HTTP ' + res.status + ').')); }
        out.append(renderResult(res.data));
        out.hidden = false;
        out.scrollIntoView({ behavior: 'smooth', block: 'start' });
      });

      function start(btn, text) { btn.disabled = true; document.getElementById('progress-text').textContent = text; progress.hidden = false; }
      function showError(msg) { progress.hidden = true; errBox.textContent = msg; errBox.hidden = false; var b = form.querySelector('button[type=submit]'); if (b) b.disabled = false; }
    });
  }

  window.TI = { el: el, api: api, badge: badge, statusBadge: statusBadge, renderResult: renderResult, simpleTable: simpleTable };
  setupScanForms();
})();
