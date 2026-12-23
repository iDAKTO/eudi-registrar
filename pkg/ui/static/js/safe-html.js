// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

// Escaping helpers for scripts that write markup: see the "safe-html-js" partial.
(function () {
  if (window.html) return;
  function SafeHTML(s) { this.s = s; }
  SafeHTML.prototype.toString = function () { return this.s; };
  // Order matters: "&" first.
  function esc(v) {
    return String(v === null || v === undefined ? "" : v)
      .split("&").join("&amp;")
      .split("<").join("&lt;")
      .split(">").join("&gt;")
      .split('"').join("&quot;")
      .split("'").join("&#39;");
  }
  function part(v) {
    if (v instanceof SafeHTML) return v.s;
    if (Array.isArray(v)) return v.map(part).join("");
    return esc(v);
  }
  function escArgs(args) {
    return Array.prototype.map.call(args, function (a) { return esc(a); });
  }
  window.escapeHTML = function (v) { return new SafeHTML(esc(v)); };
  window.html = function (strings) {
    var out = strings[0];
    for (var i = 1; i < strings.length; i++) { out += part(arguments[i]) + strings[i]; }
    return new SafeHTML(out);
  };
  window.tEsc = function () { return new SafeHTML(esc(window.I18N.t.apply(window.I18N, arguments))); };
  window.tHTML = function (key) {
    var a = escArgs(arguments); a[0] = key;
    return new SafeHTML(window.I18N.t.apply(window.I18N, a));
  };
  window.nHTML = function (key, count) {
    var a = escArgs(arguments); a[0] = key; a[1] = count;
    return new SafeHTML(window.I18N.n.apply(window.I18N, a));
  };
})();
