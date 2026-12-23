// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

// Catalogue texts for the scripts of a page: see the "i18n-js" partial.
(function () {
  // The language is carried by the data-lang attribute of the message blocks.
  function langOfPage() {
    var el = document.querySelector("script.i18n-messages[data-lang]");
    return el ? el.getAttribute("data-lang") : "";
  }
  var I = window.I18N;
  if (!I) {
    var m = {};
    var fmt = function (s, a) {
      return String(s).replace(/\{([1-9][0-9]?)\}/g, function (p, n) { n = +n; return n < a.length ? String(a[n]) : p; });
    };
    I = window.I18N = {
      lang: langOfPage(),
      m: m,
      t: function (k) { return fmt(Object.prototype.hasOwnProperty.call(m, k) ? m[k] : k, arguments); },
      n: function (k, c) {
        var cat = (I.lang === "fr" ? (Math.abs(c) < 2) : (Math.abs(c) === 1)) ? "one" : "other";
        var s = m[k + "#" + cat] !== undefined ? m[k + "#" + cat] : (m[k] !== undefined ? m[k] : k);
        var a = Array.prototype.slice.call(arguments, 1);
        a.unshift(k);
        return fmt(s, a);
      }
    };
  }
  var els = document.querySelectorAll("script.i18n-messages");
  for (var i = 0; i < els.length; i++) {
    try { var d = JSON.parse(els[i].textContent); for (var k in d) { I.m[k] = d[k]; } } catch (e) { /* unreadable block: keys are shown as they are */ }
  }
})();
