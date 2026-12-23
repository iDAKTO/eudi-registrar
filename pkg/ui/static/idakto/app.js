/*
 * Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
 * SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2
 */
/**
 * Registrar EUDI — Client Application Script (iDAKTO Theme)
 * Accessible, unobtrusive vanilla JS that runs under a strict content security policy (no inline event handler).
 */
(function() {
  'use strict';

  // Catalogue texts: "i18n-js" block of the layout (common.js.* keys).
  function t(key) {
    return (window.I18N && typeof window.I18N.t === 'function') ? window.I18N.t(key) : key;
  }

  // A button label is replaced by plain text (never parsed as markup); the
  // original children are kept so that they can be put back.
  var originals = new WeakMap();
  function showText(el, text) {
    if (!originals.has(el)) {
      originals.set(el, Array.prototype.slice.call(el.childNodes));
    }
    el.textContent = text;
  }
  function restoreContent(el) {
    var orig = originals.get(el);
    if (orig) {
      el.replaceChildren.apply(el, orig);
      return true;
    }
    return false;
  }

  // Named handlers: a page script registers functions in RegistrarActions;
  // elements name them in data-action (click) and data-on-change (change).
  // Each function receives the element carrying the attribute and the event.
  var actions = (window.RegistrarActions = window.RegistrarActions || {});
  function runAction(attr, e) {
    var el = e.target.closest ? e.target.closest('[' + attr + ']') : null;
    if (!el) return false;
    var name = el.getAttribute(attr);
    if (Object.prototype.hasOwnProperty.call(actions, name) && typeof actions[name] === 'function') {
      actions[name](el, e);
    }
    return true;
  }

  var openers = new WeakMap();
  document.addEventListener('close', function(e) {
    var opener = openers.get(e.target);
    if (opener && document.contains(opener)) {
      opener.focus();
    }
  }, true);

  // 1. Click Event Delegation
  document.addEventListener('click', function(e) {
    // Confirmation before a button or a link acts (a form uses data-confirm
    // on the form element itself, handled on submit).
    var confirmEl = e.target.closest ? e.target.closest('button[data-confirm], a[data-confirm]') : null;
    // A button whose form is not valid asks nothing: the browser says what is missing first.
    if (confirmEl && confirmEl.form && !confirmEl.form.checkValidity()) {
      return;
    }
    if (confirmEl && !window.confirm(confirmEl.getAttribute('data-confirm'))) {
      e.preventDefault();
      return;
    }

    // Open a dialog by id. On a link, the link is followed when the page has no such dialog.
    var modalOpen = e.target.closest('[data-modal-open]');
    if (modalOpen) {
      var openEl = document.getElementById(modalOpen.getAttribute('data-modal-open'));
      if (openEl && typeof openEl.showModal === 'function') {
        e.preventDefault();
        // The element that opened the dialog gets the focus back when the dialog closes (Escape included):
        // not every browser focuses a link or a button that is clicked.
        openers.set(openEl, modalOpen);
        openEl.showModal();
      }
      return;
    }

    if (runAction('data-action', e)) return;

    // A. Toggle decoded drawer (WRPRC JAdES Payload)
    var toggleBtn = e.target.closest('[data-toggle-target]');
    if (toggleBtn) {
      var targetId = toggleBtn.getAttribute('data-toggle-target');
      var targetEl = document.getElementById(targetId);
      if (targetEl) {
        var isHidden = targetEl.style.display === 'none' || window.getComputedStyle(targetEl).display === 'none';
        targetEl.style.display = isHidden ? 'block' : 'none';
        toggleBtn.setAttribute('aria-expanded', isHidden ? 'true' : 'false');
        if (isHidden) {
          showText(toggleBtn, t('common.js.decoded_hide'));
        } else if (!restoreContent(toggleBtn)) {
          toggleBtn.textContent = t('common.js.decoded_show');
        }
      }
      return;
    }

    // B. Copy text to clipboard (e.g. .p12 password)
    var copyBtn = e.target.closest('[data-copy-target]');
    if (copyBtn) {
      var copyInputId = copyBtn.getAttribute('data-copy-target');
      var copyInput = document.getElementById(copyInputId);
      if (copyInput) {
        var textToCopy = copyInput.value || copyInput.textContent || '';
        copyToClipboard(textToCopy, function(success) {
          if (success) {
            showText(copyBtn, t('common.js.copied'));
            copyBtn.classList.add('btn-copied');

            var feedbackEl = document.getElementById('copy-feedback-' + copyInputId);
            if (feedbackEl) {
              feedbackEl.style.display = 'block';
            }

            setTimeout(function() {
              restoreContent(copyBtn);
              copyBtn.classList.remove('btn-copied');
              if (feedbackEl) {
                feedbackEl.style.display = 'none';
              }
            }, 2500);
          }
        });
      }
      return;
    }

    // C. Password Show / Hide Toggle
    var pwdToggle = e.target.closest('[data-toggle-password]');
    if (pwdToggle) {
      var pwdInputId = pwdToggle.getAttribute('data-toggle-password');
      var pwdInput = document.getElementById(pwdInputId);
      if (pwdInput) {
        if (pwdInput.type === 'password') {
          pwdInput.type = 'text';
          pwdToggle.setAttribute('aria-label', t('common.js.hide_password'));
          pwdToggle.textContent = t('common.js.hide');
        } else {
          pwdInput.type = 'password';
          pwdToggle.setAttribute('aria-label', t('common.js.show_password'));
          pwdToggle.textContent = t('common.js.show');
        }
      }
      return;
    }

    // D. Modal Close Button
    var modalClose = e.target.closest('[data-modal-close]');
    if (modalClose) {
      var modalId = modalClose.getAttribute('data-modal-close');
      var modalEl = document.getElementById(modalId);
      if (modalEl && typeof modalEl.close === 'function') {
        modalEl.close();
      }
      return;
    }

    // E. Stepper navigation in the new-request wizard
    var stepBtn = e.target.closest('[data-step-target]');
    if (stepBtn) {
      var targetStep = parseInt(stepBtn.getAttribute('data-step-target'), 10);
      if (!isNaN(targetStep) && typeof window.goToStep === 'function') {
        window.goToStep(targetStep);
      }
      return;
    }
  });

  // 2. Change Event Delegation
  document.addEventListener('change', function(e) {
    runAction('data-on-change', e);

    // Format radio change in certificates.html (p12 vs pem vs jwk)
    if (e.target.name === 'format' && e.target.type === 'radio') {
      var pwdBlock = document.getElementById('p12-pwd-block');
      if (pwdBlock) {
        var isP12 = (e.target.value === 'p12');
        pwdBlock.style.display = isP12 ? 'block' : 'none';
        // The password is mandatory for PKCS#12 only: a disabled field is neither required nor sent.
        var pwdInput = document.getElementById('p12-password');
        if (pwdInput) { pwdInput.disabled = !isP12; }
      }
    }

    // Auto-submit select
    if (e.target.matches('[data-auto-submit]')) {
      if (e.target.form) e.target.form.submit();
    }

    // Country select change in nouvelle_demande
    if (e.target.id === 'inp-country' && typeof window.updateCountryPrefix === 'function') {
      window.updateCountryPrefix();
    }

    // Cred profile radio change in nouvelle_demande
    if (e.target.name === 'cred_profile' && typeof window.updateCredProfile === 'function') {
      window.updateCredProfile(e.target.value);
    }

    // Operator WRP lifecycle action / origin
    if (e.target.id === 'lifecycleAction' && typeof window.updateImpactSummary === 'function') {
      window.updateImpactSummary();
    }
    if (e.target.id === 'lifecycleOrigin' && typeof window.toggleProportionality === 'function') {
      window.toggleProportionality();
    }
  });

  // 3. Form Submit Confirmation Delegation
  //    A form marked data-single-submit is sent once per page: a second click or a second form of the
  //    page (a decision sent by another button) is ignored while the first answer is awaited, and the
  //    submit buttons are disabled so that the page says so. The server still refuses a repeat.
  var submitting = false;
  document.addEventListener('submit', function(e) {
    var form = e.target;
    var confirmMsg = form.getAttribute('data-confirm');
    if (confirmMsg) {
      if (!window.confirm(confirmMsg)) {
        e.preventDefault();
        return false;
      }
    }
    if (form.hasAttribute('data-single-submit')) {
      // A submission that another handler of the form refused leaves the form usable.
      if (e.defaultPrevented) return;
      if (submitting) {
        e.preventDefault();
        return false;
      }
      submitting = true;
      // After the browser has read the form: the button that was pressed is part of what is sent.
      setTimeout(function() {
        document.querySelectorAll('form[data-single-submit]').forEach(function(f) {
          Array.prototype.forEach.call(f.elements, function(el) {
            if (el.type === 'submit') el.disabled = true;
          });
        });
      }, 0);
    }
  });

  // Escape closes the navigation menu of a small screen and returns the focus to its button.
  document.addEventListener('keydown', function(e) {
    if (e.key !== 'Escape') return;
    var menu = document.querySelector('details.idk-mobile-menu[open]');
    if (!menu) return;
    menu.removeAttribute('open');
    var summary = menu.querySelector('summary');
    if (summary) summary.focus();
  });

  // A page restored from the back-forward cache shows the state it had when it was left: show the
  // current one.
  window.addEventListener('pageshow', function(e) {
    if (e.persisted && submitting) window.location.reload();
  });

  // Helper: Copy text with fallback for non-secure contexts
  function copyToClipboard(text, callback) {
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text).then(function() {
        callback(true);
      }).catch(function() {
        fallbackCopy(text, callback);
      });
    } else {
      fallbackCopy(text, callback);
    }
  }

  function fallbackCopy(text, callback) {
    try {
      var tempInput = document.createElement('textarea');
      tempInput.value = text;
      tempInput.style.position = 'fixed';
      tempInput.style.top = '-9999px';
      tempInput.style.left = '-9999px';
      document.body.appendChild(tempInput);
      tempInput.focus();
      tempInput.select();
      var successful = document.execCommand('copy');
      document.body.removeChild(tempInput);
      callback(successful);
    } catch (err) {
      console.warn('Fallback copy error:', err);
      callback(false);
    }
  }

})();
