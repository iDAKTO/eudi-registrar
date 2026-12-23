// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

function addDomainRow(val) {
  const container = document.getElementById('domains-list-container');
  if (!container) return;
  const rows = container.getElementsByClassName('domain-row');
  if (rows.length >= 10) {
    const warn = document.getElementById('domain-limit-warning');
    if (warn) warn.style.display = 'block';
    return;
  }
  const div = document.createElement('div');
  div.className = 'domain-row';
  div.style.cssText = 'display:flex; gap:8px; align-items:center;';
  div.innerHTML = html`<input class="input domain-input" type="text" name="dns_names[]" value="${val || ''}" pattern="^([a-z0-9]([a-z0-9\\-]*[a-z0-9])?\\.)+[a-z0-9]([a-z0-9\\-]*[a-z0-9])?$" style="font-family:monospace; font-size:13px;" data-on-change="sanitizeDomainInput"><button type="button" class="btn btn--tertiary btn--sm" data-action="removeDomainRow" style="color:#ef4444; padding:6px 12px;">✕</button>`;
  div.querySelector('input').placeholder = I18N.t('declarant.js.domain_placeholder');
  div.querySelector('button').title = I18N.t('declarant.js.domain_delete');
  container.appendChild(div);
  updateAddDomainButton();
}

function removeDomainRow(btn) {
  const row = btn.closest('.domain-row');
  const container = document.getElementById('domains-list-container');
  if (!container) return;
  if (container.getElementsByClassName('domain-row').length > 1) {
    row.remove();
  } else {
    const inp = row.querySelector('input');
    if (inp) inp.value = '';
  }
  updateAddDomainButton();
}

function updateAddDomainButton() {
  const container = document.getElementById('domains-list-container');
  if (!container) return;
  const rows = container.getElementsByClassName('domain-row');
  const btn = document.getElementById('btn-add-domain');
  const warn = document.getElementById('domain-limit-warning');
  if (btn) btn.disabled = (rows.length >= 10);
  if (warn) warn.style.display = (rows.length >= 10 ? 'block' : 'none');
}

function sanitizeDomainInput(inp) {
  if (inp && inp.value) {
    inp.value = inp.value.trim().toLowerCase();
  }
}

// Handlers named by the data-action and data-on-change attributes of the page
// (dispatched by the delegated listeners of app.js).
(function () {
  var actions = (window.RegistrarActions = window.RegistrarActions || {});
  actions.addDomainRow = function () { addDomainRow(); };
  actions.removeDomainRow = function (el) { removeDomainRow(el); };
  actions.sanitizeDomainInput = function (el) { sanitizeDomainInput(el); };
})();
