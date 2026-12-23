// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

// Status label: text of the matching option in the list (translated), otherwise the code.
function statusOptionLabel(select, code) {
  for (var i = 0; i < select.options.length; i++) {
    if (select.options[i].value === code) return select.options[i].text;
  }
  return code;
}

function openStatusConfirmModal(entityId, legalName, currentStatus) {
  var select = document.getElementById('select-status-' + entityId);
  if (!select) return;
  var newStatus = select.value;

  if (newStatus === currentStatus) {
    alert(I18N.t('admin.js.status_identical', statusOptionLabel(select, newStatus)));
    return;
  }

  var modal = document.getElementById('status-confirm-modal');
  var form = document.getElementById('modal-status-form');
  form.action = '/admin/debug/entities/' + encodeURIComponent(entityId) + '/status';
  document.getElementById('modal-target-status').value = newStatus;
  document.getElementById('modal-entity-name').textContent = legalName;
  document.getElementById('modal-entity-id').textContent = entityId;
  document.getElementById('modal-transition-from').textContent = statusOptionLabel(select, currentStatus);
  document.getElementById('modal-transition-to').textContent = statusOptionLabel(select, newStatus);

  var consequenceBox = document.getElementById('modal-consequence-box');
  var submitBtn = document.getElementById('modal-submit-btn');
  submitBtn.disabled = false;

  var consequenceTitle = '';
  var consequenceEffect = '';
  var boxBg = '#EFF6FF';
  var boxBorder = '1px solid #93C5FD';
  var boxColor = '#1E40AF';

  if (currentStatus === 'REGISTERED' && newStatus === 'SUSPENDED') {
    consequenceTitle = I18N.t('admin.js.suspend_title');
    consequenceEffect = I18N.t('admin.js.suspend_effect');
    boxBg = '#FEF3C7';
    boxBorder = '1px solid #FCD34D';
    boxColor = '#92400E';
  } else if (currentStatus === 'SUSPENDED' && newStatus === 'REGISTERED') {
    consequenceTitle = I18N.t('admin.js.lift_title');
    consequenceEffect = I18N.t('admin.js.lift_effect');
    boxBg = '#F0FDF4';
    boxBorder = '1px solid #86EFAC';
    boxColor = '#166534';
  } else if (newStatus === 'CANCELLED') {
    consequenceTitle = I18N.t('admin.js.cancel_title');
    // The reason code is shown as code: the text is split at the place of the parameter, so that
    // every part is escaped and only the <code> element is markup.
    var cancelParts = I18N.t('admin.js.cancel_effect', '\u0001').split('\u0001');
    consequenceEffect = html`${cancelParts[0]}<code>cessationOfOperation</code>${cancelParts[1] || ''}`;
    boxBg = '#FEF2F2';
    boxBorder = '1px solid #FCA5A5';
    boxColor = '#991B1B';
  } else {
    consequenceTitle = I18N.t('admin.js.unsupported_title');
    consequenceEffect = I18N.t('admin.js.unsupported_effect');
    boxBg = '#FEF2F2';
    boxBorder = '1px solid #FCA5A5';
    boxColor = '#991B1B';
    submitBtn.disabled = true;
  }

  consequenceBox.innerHTML = html`<strong>${consequenceTitle}</strong><br>${consequenceEffect}`;
  consequenceBox.style.background = boxBg;
  consequenceBox.style.border = boxBorder;
  consequenceBox.style.color = boxColor;

  if (modal.showModal) {
    modal.showModal();
  } else {
    modal.setAttribute('open', '');
  }
}

function closeStatusConfirmModal() {
  var modal = document.getElementById('status-confirm-modal');
  if (modal.close) {
    modal.close();
  } else {
    modal.removeAttribute('open');
  }
}

// Handlers named by the data-action attributes of the page (dispatched by the
// delegated listeners of app.js).
(function () {
  var actions = (window.RegistrarActions = window.RegistrarActions || {});
  actions.openStatusConfirmModal = function (el) {
    openStatusConfirmModal(el.getAttribute('data-entity-id'), el.getAttribute('data-legal-name'), el.getAttribute('data-current-status'));
  };
  actions.closeStatusConfirmModal = function () { closeStatusConfirmModal(); };
})();
