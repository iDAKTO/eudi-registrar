// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

// The invitation link of the top bar leads here with ?invite=1: the dialog opens on arrival.
(function () {
  var dialog = document.getElementById('invite-modal');
  if (!dialog || typeof dialog.showModal !== 'function') return;
  if (new URLSearchParams(window.location.search).get('invite') === '1' && !dialog.open) {
    dialog.showModal();
  }
})();

// An invitation names at least one identity provider: the browser says so before the server does
// (which refuses it anyway). The message is held by the first box.
(function () {
  var group = document.getElementById('invite-providers');
  if (!group) return;
  var boxes = group.querySelectorAll('input[type="checkbox"][name="providers"]');
  if (!boxes.length) return;
  function sync() {
    var any = Array.prototype.some.call(boxes, function (b) { return b.checked; });
    boxes[0].setCustomValidity(any ? '' : group.getAttribute('data-none-selected') || '');
  }
  Array.prototype.forEach.call(boxes, function (b) { b.addEventListener('change', sync); });
  sync();
})();
