/* Threat Intelligence page: "Test connection" buttons. */
(function () {
  'use strict';
  var T = window.TI;
  document.querySelectorAll('.test-btn').forEach(function (btn) {
    btn.addEventListener('click', async function () {
      var card = btn.closest('.integration');
      var msg = card.querySelector('.js-msg');
      btn.disabled = true;
      msg.textContent = ' Testing...';
      var res = await T.api('/api/integrations/' + btn.dataset.slug + '/test', { method: 'POST' });
      btn.disabled = false;
      if (!res.ok) { msg.textContent = ' ' + (res.data.error || 'The test could not run.'); return; }
      var i = res.data.integration;
      msg.textContent = ' ' + res.data.status + ': ' + res.data.detail;
      card.querySelector('.js-conn').textContent = i.connection;
      card.querySelector('.js-check').textContent = i.last_check || 'never';
      card.querySelector('.js-success').textContent = i.last_success || 'never';
      card.querySelector('.js-error').textContent = i.last_error || 'none';
    });
  });
})();
