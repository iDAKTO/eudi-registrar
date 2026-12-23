// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

// Copy buttons of the registration certificate panels: the text of the element
// named by data-copy-source goes to the clipboard, then the message of
// data-copied-message is shown.
(function () {
  var actions = (window.RegistrarActions = window.RegistrarActions || {});
  actions.copyAndNotify = function (el) {
    var source = document.getElementById(el.getAttribute('data-copy-source'));
    if (source && navigator.clipboard) {
      navigator.clipboard.writeText(source.textContent.trim());
    }
    alert(el.getAttribute('data-copied-message'));
  };
})();

// The key can be downloaded once: after the first submission of the form its button is disabled,
// and a second submission is ignored (a double click would otherwise end on the page that says
// the key was already delivered). A "Cancel" in the confirmation sends nothing, and leaves the
// button as it was.
(function () {
  var form = document.querySelector('form[action="/declarant/certificates/download-key"]');
  if (!form) return;
  form.addEventListener('submit', function (e) {
    if (form.getAttribute('data-submitted') === '1') {
      e.preventDefault();
      return;
    }
    // The confirmation (page script) runs after this listener and may cancel the submission.
    setTimeout(function () {
      if (e.defaultPrevented) return;
      form.setAttribute('data-submitted', '1');
      form.querySelectorAll('button[type="submit"]').forEach(function (b) { b.disabled = true; });
    }, 0);
  });
})();
