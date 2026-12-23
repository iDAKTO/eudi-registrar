// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

function toggleProportionality() {
  // A cancelled registration is final: the page has no form.
  if (!document.getElementById('lifecycleOrigin')) return;
  const origin = document.getElementById('lifecycleOrigin').value;
  const propBox = document.getElementById('propBox');
  const controlBox = document.getElementById('controlBodyBox');
  // The reference of the organisation's own request belongs to that origin only, and is
  // required there.
  const requestRefBox = document.getElementById('requestRefBox');
  const requestRef = document.getElementById('inp-request-ref');
  const askedByOrganisation = origin === 'WRP_SELF';
  requestRefBox.style.display = askedByOrganisation ? 'block' : 'none';
  requestRef.required = askedByOrganisation;
  if (origin === 'OPERATOR_INITIATIVE') {
    propBox.style.display = 'block';
    controlBox.style.display = 'none';
  } else if (origin === 'CONTROL_BODY') {
    propBox.style.display = 'none';
    controlBox.style.display = 'block';
  } else {
    propBox.style.display = 'none';
    controlBox.style.display = 'none';
  }
}

function updateImpactSummary() {
  const actionEl = document.getElementById('lifecycleAction');
  const act = actionEl.value;
  const txt = document.getElementById('impactText');
  if (act === '') {
    // Back to the blank choice: nothing of the previous action stays, neither in the box nor in
    // the confirmation (the form cannot be sent without an action). The box says nothing until an
    // action is chosen.
    txt.innerText = '';
    const blankForm = document.getElementById('lifecycleForm');
    if (blankForm) blankForm.removeAttribute('data-confirm');
    return;
  }
  if (act === 'RESUME') {
    txt.innerText = I18N.t("operator.js.impact_resume");
  } else if (act === 'SUSPEND') {
    txt.innerText = I18N.t("operator.js.impact_suspend", Number(actionEl.getAttribute('data-active-wrpacs')), Number(actionEl.getAttribute('data-active-wrprcs')));
  } else if (act === 'CANCEL') {
    txt.innerText = I18N.t("operator.js.impact_cancel");
  }
  // The confirmation names the action selected (each option carries its own text, so the
  // form is right for the action it opens with even before this runs).
  const form = document.getElementById('lifecycleForm');
  const opt = actionEl.options[actionEl.selectedIndex];
  if (form && opt && opt.getAttribute('data-confirm')) {
    form.setAttribute('data-confirm', opt.getAttribute('data-confirm'));
  }
}

// Enter in a text field must not send a suspension or a cancellation: the decision is sent
// with the button only.
const lifecycleForm = document.getElementById('lifecycleForm');
if (lifecycleForm) {
  lifecycleForm.addEventListener('keydown', e => {
    if (e.key === 'Enter' && e.target && e.target.tagName === 'INPUT' && e.target.type !== 'submit') {
      e.preventDefault();
    }
  });
}

toggleProportionality();
// The text of the impact and the confirmation are computed for the action selected when the
// page opens (a suspended organisation opens on "lift the suspension").
if (document.getElementById('lifecycleAction')) updateImpactSummary();
