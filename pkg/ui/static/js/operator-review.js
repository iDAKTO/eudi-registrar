// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

// A decision can be made without this script: the page carries three submit buttons, each with
// its own action, and the server refuses an acceptance whose review grid is not complete. The
// accept button is enabled in the markup so that the page works without scripts; this script
// disables it until every box of the grid is ticked, and keeps the two text areas exclusive.
const checkboxes = document.querySelectorAll('.verify-check');
const btnAccept = document.getElementById('btnAccept');

function updateAcceptButton() {
  if (!btnAccept) return;
  let allChecked = true;
  checkboxes.forEach(cb => {
    if (!cb.checked) allChecked = false;
  });
  if (allChecked) {
    btnAccept.disabled = false;
    btnAccept.innerText = I18N.t("operator.js.accept_ready");
  } else {
    btnAccept.disabled = true;
    btnAccept.innerText = I18N.t("operator.js.accept_incomplete");
  }
}

checkboxes.forEach(cb => {
  cb.addEventListener('change', updateAcceptButton);
});

// Enter in a box must not send a decision: the decision is sent with a button only.
checkboxes.forEach(cb => {
  cb.addEventListener('keydown', e => {
    if (e.key === 'Enter') e.preventDefault();
  });
});

// A page that opens with every box already ticked enables the button at once.
updateAcceptButton();

// Only one of the two text areas is open at a time.
document.querySelectorAll('details.decision-box').forEach(d => {
  d.addEventListener('toggle', () => {
    if (!d.open) return;
    document.querySelectorAll('details.decision-box').forEach(o => {
      if (o !== d) o.open = false;
    });
  });
});
