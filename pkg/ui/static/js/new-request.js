// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

// Set by the template on the form: whether the request is made for a registered provider.
const isExistingWRP = (document.getElementById('wizard-form') || document.body).getAttribute('data-existing-wrp') === 'true';
const stepTitles = isExistingWRP ? [
  I18N.t("newreq.js.step_service"),
  I18N.t("newreq.js.step_summary_confirm")
] : [
  I18N.t("newreq.js.step_identity"),
  I18N.t("newreq.js.step_rep"),
  I18N.t("newreq.js.step_dpa"),
  I18N.t("newreq.js.step_service"),
  I18N.t("newreq.js.step_summary_file")
];

function updateCountryPrefix() {
  const c = document.getElementById('inp-country').value;
  const dpaMap = {
    'FR': { name: "Commission Nationale de l'Informatique et des Libertés (CNIL)", uri: "https://www.cnil.fr" },
    'DE': { name: "Der Bundesbeauftragte für den Datenschutz und die Informationsfreiheit (BfDI)", uri: "https://www.bfdi.bund.de" },
    'BE': { name: "Autorité de protection des données / Gegevensbeschermingsautoriteit (APD-GBA)", uri: "https://www.autoriteprotectiondonnees.be" },
    'ES': { name: "Agencia Española de Protección de Datos (AEPD)", uri: "https://www.aepd.es" },
    'IT': { name: "Garante per la protezione dei dati personali", uri: "https://www.garanteprivacy.it" },
    'LU': { name: "Commission Nationale pour la Protection des Données (CNPD)", uri: "https://cnpd.public.lu" },
    'NL': { name: "Autoriteit Persoonsgegevens (AP)", uri: "https://www.autoriteitpersoonsgegevens.nl" },
    'EL': { name: "Hellenic Data Protection Authority (HDPA)", uri: "https://www.dpa.gr" }
  };
  const set = (id, value) => {
    const el = document.getElementById(id);
    if (el) el.value = value;
  };
  // The contact of the previous authority never stays with another one.
  set('inp-dpa-email', '');
  set('inp-dpa-phone', '');
  const select = document.getElementById('inp-country');
  if (dpaMap[c]) {
    set('inp-dpa-name', dpaMap[c].name);
    set('inp-dpa-country', c);
    set('inp-dpa-uri', dpaMap[c].uri);
  } else if (c === select.getAttribute('data-deployment-country')) {
    // The country of the deployment has the authority set in its settings.
    set('inp-dpa-name', select.getAttribute('data-deployment-dpa-name') || '');
    set('inp-dpa-country', c);
    set('inp-dpa-uri', select.getAttribute('data-deployment-dpa-uri') || '');
  } else {
    // No authority is known for this country: nothing stale is left, the declarant fills it in.
    set('inp-dpa-name', '');
    set('inp-dpa-country', c);
    set('inp-dpa-uri', '');
  }
}

// Multi-attestation state: array of { id, doctype, format, type, label, isCustom, loading, claims: [...] }
let selectedAttestations = [];

// Provided attestations state: array of { format, type, isCustom }
let providedAttestations = [];

function renderProvidedAttestations() {
  const container = document.getElementById('provided-attestations-container');
  if (!container) return;
  container.innerHTML = '';
  if (providedAttestations.length === 0) {
    container.innerHTML = html`<span class="text-xs text-muted" style="font-style:italic;">${tEsc("newreq.js.provided_empty")}</span>`;
    return;
  }
  providedAttestations.forEach((att, idx) => {
    const row = document.createElement('div');
    row.style = 'display:flex; align-items:center; gap:8px; background:#fff; padding:6px 12px; border:1px solid #bbf7d0; border-radius:6px;';
    const customBadge = att.isCustom ? html`<span class="badge" style="background:#fef3c7; color:#92400e; font-size:11px; font-weight:700; padding:2px 8px; border-radius:4px; border:1px solid #fde68a;">${tEsc("newreq.js.badge_off_catalogue")}</span>` : '';
    row.innerHTML = html`
      <span class="badge" style="background:#dcfce7; color:#166534; font-size:11px; font-weight:700; padding:2px 8px; border-radius:4px;">${att.format}</span>
      ${customBadge}
      <code style="font-size:12px; font-weight:600; color:#166534; flex:1;">${att.type}</code>
      <input type="hidden" name="provided_attestation_format" value="${att.format}">
      <input type="hidden" name="provided_attestation_type" value="${att.type}">
      <button type="button" class="btn btn-xs" style="background:#fee2e2; color:#991b1b; border:none; padding:2px 8px; border-radius:4px; cursor:pointer;">${tEsc("newreq.js.provided_remove")}</button>
    `;
    row.querySelector('button').addEventListener('click', () => removeProvidedAttestation(idx));
    container.appendChild(row);
  });
}

function addProvidedFromPicker() {
  const picker = document.getElementById('select-add-provided-attestation');
  if (!picker) return;
  const val = picker.value;
  if (val === '__custom__') {
    const pane = document.getElementById('custom-provided-attestation-pane');
    if (pane) pane.style.display = 'block';
    return;
  }
  const opt = picker.options[picker.selectedIndex];
  const fmt = opt.getAttribute('data-format');
  const typ = opt.getAttribute('data-type');
  if (!providedAttestations.some(a => a.format === fmt && a.type === typ)) {
    providedAttestations.push({ format: fmt, type: typ, isCustom: false });
    renderProvidedAttestations();
  }
}

function confirmAddCustomProvidedAttestation() {
  const typ = document.getElementById('inp-custom-provided-type').value.trim();
  const fmt = document.getElementById('inp-custom-provided-format').value;
  if (!typ) {
    alert(I18N.t("newreq.js.provided_type_required"));
    return;
  }
  if (!providedAttestations.some(a => a.format === fmt && a.type === typ)) {
    providedAttestations.push({ format: fmt, type: typ, isCustom: true });
    renderProvidedAttestations();
  }
  document.getElementById('inp-custom-provided-type').value = '';
  closeCustomProvidedPane();
}

function closeCustomProvidedPane() {
  const pane = document.getElementById('custom-provided-attestation-pane');
  if (pane) pane.style.display = 'none';
  const picker = document.getElementById('select-add-provided-attestation');
  if (picker && picker.options.length > 0) picker.selectedIndex = 0;
}

function removeProvidedAttestation(idx) {
  providedAttestations.splice(idx, 1);
  renderProvidedAttestations();
}

function toggleServiceProviderFields() {
  const spCheckbox = document.getElementById('ent-sp');
  const isSP = spCheckbox ? spCheckbox.checked : false;

  const policyContainer = document.getElementById('container-policy-url');
  const purposesContainer = document.getElementById('container-purposes');
  const reqAttSection = document.getElementById('section-requested-attestations');

  const policyInput = document.getElementById('inp-policy-url');
  const purposeFR = document.getElementById('inp-purpose-fr');
  const purposeEN = document.getElementById('inp-purpose-en');

  const stars = document.querySelectorAll('.sp-required-star');

  if (isSP) {
    if (policyContainer) policyContainer.style.display = '';
    if (purposesContainer) purposesContainer.style.display = '';
    if (reqAttSection) reqAttSection.style.display = '';

    if (policyInput) policyInput.required = true;
    if (purposeFR) purposeFR.required = true;
    if (purposeEN) purposeEN.required = true;
    stars.forEach(s => s.style.display = '');
  } else {
    if (policyContainer) policyContainer.style.display = 'none';
    if (purposesContainer) purposesContainer.style.display = 'none';
    if (reqAttSection) reqAttSection.style.display = 'none';

    if (policyInput) { policyInput.required = false; policyInput.setCustomValidity(''); }
    if (purposeFR) { purposeFR.required = false; purposeFR.setCustomValidity(''); }
    if (purposeEN) { purposeEN.required = false; purposeEN.setCustomValidity(''); }
    stars.forEach(s => s.style.display = 'none');
  }
}
window.toggleServiceProviderFields = toggleServiceProviderFields;


const knownFallbackLabels = {
  'eu.europa.ec.eudi.bida.1': I18N.t("newreq.js.label_bida"),
  'eu.europa.ec.eudi.pid.1': I18N.t("newreq.js.label_pid"),
  'org.iso.18013.5.1.mDL': I18N.t("newreq.js.label_mdl"),
  'eu.europa.ec.av.1': I18N.t("newreq.js.label_av"),
  'urn:eudi:pid:1': I18N.t("newreq.js.label_pid_sdjwt"),
  'fr.ft.hp.1.hpa': I18N.t("newreq.js.label_hpa"),
  'org.iso.23220.photoid.1': I18N.t("newreq.js.label_photoid")
};

function buildClaimPath(parentPath, childName) {
  const base = Array.isArray(parentPath) ? [...parentPath] : [parentPath];
  if (childName === undefined || childName === null) {
    return base;
  }
  return [...base, childName];
}

function getClaimParentPath(c, format) {
  if (format === 'mso_mdoc') {
    if (c.namespace && c.element) {
      return [c.namespace, c.element];
    }
    if (typeof c.path === 'string' && c.path.includes('~')) {
      return c.path.split('~');
    }
    if (Array.isArray(c.path)) {
      return [...c.path];
    }
    if (c.element) {
      return [c.namespace || '', c.element];
    }
  }
  if (Array.isArray(c.path)) {
    return [...c.path];
  }
  if (typeof c.path === 'string') {
    if (c.path.includes('~')) {
      return c.path.split('~');
    }
    return [c.path];
  }
  if (c.element) {
    return [c.element];
  }
  return [];
}

function expandSDJWTChildren(parentPath, parentLabel, children, claims) {
  for (const child of children) {
    const childPath = buildClaimPath(parentPath, child.name);
    const childLabel = parentLabel + ' › ' + child.name;
    if (child.children && child.children.length > 0) {
      expandSDJWTChildren(childPath, childLabel, child.children, claims);
    } else {
      claims.push({
        name: childLabel,
        path: childPath,
        pathJSON: JSON.stringify(childPath),
        mandatory: !!child.mandatory,
        checked: !!child.mandatory
      });
    }
  }
}

async function loadClaimsForAttestation(doctype, format) {
  if (!format) {
    format = (doctype && (doctype.startsWith('urn:') || doctype.includes('sdjwt') || doctype.includes('jwt'))) ? 'dc+sd-jwt' : 'mso_mdoc';
  }
  const res = await fetch('/api/catalog/attestations/' + encodeURIComponent(doctype) + '/claims');
  if (!res.ok) throw new Error(I18N.t("newreq.js.http_error", res.status));
  const data = await res.json();
  const claims = [];
  if (data.claims) {
    const isMdoc = format === 'mso_mdoc';
    for (const c of data.claims) {
      const parentPath = getClaimParentPath(c, format);
      if (isMdoc) {
        // For mso_mdoc there is no sub-field selection: a single checkbox for the whole element [namespace, element]
        const path = buildClaimPath(parentPath);
        let displayName = c.element || (parentPath.length > 1 ? parentPath[1] : parentPath[0]);
        if (c.children && c.children.length > 0) {
          const subNames = c.children.map(ch => ch.name).join(', ');
          displayName = I18N.t("newreq.js.mdoc_contains", displayName, subNames);
        }
        claims.push({
          name: displayName,
          path: path,
          pathJSON: JSON.stringify(path),
          mandatory: !!c.mandatory,
          checked: !!c.mandatory
        });
      } else {
        // For dc+sd-jwt, fine-grained sub-field selection remains possible
        if (c.children && c.children.length > 0) {
          expandSDJWTChildren(parentPath, c.element || parentPath[0], c.children, claims);
        } else {
          const path = buildClaimPath(parentPath);
          claims.push({
            name: c.element || (Array.isArray(path) ? path[path.length - 1] : path),
            path: path,
            pathJSON: JSON.stringify(path),
            mandatory: !!c.mandatory,
            checked: !!c.mandatory
          });
        }
      }
    }
  }
  return claims;
}

function renderAttestations() {
  const container = document.getElementById('selected-attestations-list');
  if (!container) return;
  container.innerHTML = '';

  selectedAttestations.forEach((att) => {
    const card = document.createElement('div');
    card.className = 'card p-3';
    card.style.background = '#ffffff';
    card.style.border = '1px solid #cbd5e1';
    card.style.borderRadius = '8px';
    card.style.boxShadow = '0 1px 3px rgba(0,0,0,0.05)';

    // Header
    const header = document.createElement('div');
    header.style.display = 'flex';
    header.style.justifyContent = 'space-between';
    header.style.flexWrap = 'wrap';
    header.style.gap = '8px';
    header.style.alignItems = 'center';
    header.style.marginBottom = '12px';
    header.style.paddingBottom = '8px';
    header.style.borderBottom = '1px solid #f1f5f9';

    const titleDiv = document.createElement('div');
    const offCatalogueBadge = att.isCustom ? html`<span style="font-size:11px; background:#fef3c7; color:#92400e; padding:2px 6px; border-radius:4px;">${tEsc("newreq.js.badge_off_catalogue")}</span>` : '';
    titleDiv.innerHTML = html`<h4 style="font-size:15px; font-weight:700; margin:0 0 4px; color:#00057B;">📄 ${att.label}</h4>
    <div style="display:flex; gap:6px; align-items:center; flex-wrap:wrap;">
      <span style="font-size:11px; font-weight:600; background:#e0f2fe; color:#0369a1; padding:2px 8px; border-radius:12px;">${att.format}</span>
      <code style="font-size:11px; background:#f1f5f9; padding:2px 6px; border-radius:4px; color:#475569;">${att.type || att.doctype}</code>
      ${offCatalogueBadge}
    </div>`;

    header.appendChild(titleDiv);

    if (selectedAttestations.length > 1) {
      const delBtn = document.createElement('button');
      delBtn.type = 'button';
      delBtn.className = 'btn text-xs';
      delBtn.style.background = '#fee2e2';
      delBtn.style.color = '#b91c1c';
      delBtn.style.border = 'none';
      delBtn.style.borderRadius = '6px';
      delBtn.style.padding = '4px 10px';
      delBtn.style.cursor = 'pointer';
      delBtn.style.fontWeight = '600';
      delBtn.textContent = I18N.t("newreq.js.remove_document");
      delBtn.onclick = () => removeAttestation(att.id);
      header.appendChild(delBtn);
    }

    card.appendChild(header);

    // Claims section
    const claimsTitle = document.createElement('div');
    claimsTitle.className = 'text-xs text-muted mb-2';
    claimsTitle.innerHTML = tHTML("newreq.js.claims_intro");
    card.appendChild(claimsTitle);

    if (att.loading) {
      const loadingDiv = document.createElement('div');
      loadingDiv.style.padding = '12px';
      loadingDiv.style.textAlign = 'center';
      loadingDiv.style.color = '#64748b';
      loadingDiv.style.fontSize = '12px';
      loadingDiv.textContent = I18N.t("newreq.js.claims_loading");
      card.appendChild(loadingDiv);
    } else if (att.error) {
      const errDiv = document.createElement('div');
      errDiv.style.padding = '10px 12px';
      errDiv.style.background = '#fef2f2';
      errDiv.style.border = '1px solid #fca5a5';
      errDiv.style.borderRadius = '6px';
      errDiv.style.marginBottom = '8px';
      errDiv.style.display = 'flex';
      errDiv.style.justifyContent = 'space-between';
      errDiv.style.alignItems = 'center';
      errDiv.innerHTML = html`<span style="color:#991b1b; font-size:12px;">⚠️ ${tHTML("newreq.js.claims_error", att.error)}</span>
        <button type="button" class="btn text-xs" style="background:#fee2e2; border:1px solid #f87171; color:#991b1b; padding:3px 10px; border-radius:4px; cursor:pointer; font-weight:600;">🔄 ${tEsc("newreq.js.retry")}</button>`;
      errDiv.querySelector('button').addEventListener('click', () => retryLoadClaims(att.id));
      card.appendChild(errDiv);
    } else if (att.claims.length === 0) {
      const emptyDiv = document.createElement('div');
      emptyDiv.style.padding = '10px';
      emptyDiv.style.color = '#64748b';
      emptyDiv.style.fontSize = '12px';
      emptyDiv.textContent = I18N.t("newreq.js.claims_none");
      card.appendChild(emptyDiv);
    } else {
      const grid = document.createElement('div');
      grid.className = 'grid-row grid-row--gutters';

      const colLeft = document.createElement('div');
      colLeft.className = 'col-12 col-md-6';
      const colRight = document.createElement('div');
      colRight.className = 'col-12 col-md-6';

      att.claims.forEach((cl, clIdx) => {
        const targetCol = (clIdx % 2 === 0) ? colLeft : colRight;
        const row = document.createElement('div');
        row.className = 'mb-1';
        const lbl = document.createElement('label');
        lbl.style.display = 'flex';
        lbl.style.alignItems = 'center';
        lbl.style.gap = '8px';
        lbl.style.cursor = 'pointer';

        const chk = document.createElement('input');
        chk.type = 'checkbox';
        chk.name = 'claims_' + att.id;
        chk.checked = cl.checked;
        chk.onchange = (e) => {
          cl.checked = e.target.checked;
          syncCredentialsJSON();
        };

        const span = document.createElement('span');
        span.className = 'text-sm claim-text';
        const mandatoryBadge = cl.mandatory ? html` <span style="font-size:11px; background:#dbeafe; color:#1e40af; padding:2px 6px; border-radius:4px; margin-left:4px;">${tEsc("newreq.js.badge_mandatory")}</span>` : '';
        span.innerHTML = html`<strong>${cl.name}</strong> <code>${cl.pathJSON}</code>${mandatoryBadge}`;

        lbl.appendChild(chk);
        lbl.appendChild(span);
        row.appendChild(lbl);
        targetCol.appendChild(row);
      });

      grid.appendChild(colLeft);
      grid.appendChild(colRight);
      card.appendChild(grid);
    }

    container.appendChild(card);
  });

  syncCredentialsJSON();
}

async function retryLoadClaims(attId) {
  const att = selectedAttestations.find(a => a.id === attId);
  if (!att) return;
  att.loading = true;
  att.error = null;
  renderAttestations();
  try {
    const claims = await loadClaimsForAttestation(att.doctype, att.format);
    att.claims = claims;
  } catch (err) {
    att.error = err.message || I18N.t("newreq.js.network_error");
  } finally {
    att.loading = false;
    renderAttestations();
  }
}

async function addAttestationFromPicker() {
  const picker = document.getElementById('select-add-attestation');
  if (!picker) return;
  const val = picker.value;
  if (val === '__custom__') {
    document.getElementById('custom-attestation-pane').style.display = 'block';
    return;
  }
  const opt = picker.options[picker.selectedIndex];
  const doctype = val;
  const format = opt.getAttribute('data-format') || 'mso_mdoc';
  const type = opt.getAttribute('data-type') || doctype;
  const rawLabel = opt.getAttribute('data-label');
  const label = (rawLabel && rawLabel !== doctype) ? rawLabel : (knownFallbackLabels[doctype] || doctype);

  if (selectedAttestations.some(a => a.doctype === doctype)) {
    alert(I18N.t("newreq.js.already_added"));
    return;
  }

  const attEntry = {
    id: 'att_' + Date.now() + '_' + Math.random().toString(36).substr(2, 4),
    doctype: doctype,
    format: format,
    type: type,
    label: label,
    isCustom: false,
    loading: true,
    claims: []
  };

  selectedAttestations.push(attEntry);
  renderAttestations();

  try {
    const claims = await loadClaimsForAttestation(doctype, format);
    attEntry.claims = claims;
    attEntry.error = null;
  } catch (err) {
    console.error('Error loading claims:', err);
    attEntry.error = err.message || I18N.t("newreq.js.network_error");
  } finally {
    attEntry.loading = false;
    renderAttestations();
  }
}

function removeAttestation(id) {
  if (selectedAttestations.length <= 1) return;
  selectedAttestations = selectedAttestations.filter(a => a.id !== id);
  renderAttestations();
}

function closeCustomPane() {
  const p = document.getElementById('custom-attestation-pane');
  if (p) p.style.display = 'none';
}

function confirmAddCustomAttestation() {
  const typeEl = document.getElementById('inp-custom-cred-type');
  const formatEl = document.getElementById('inp-custom-cred-format');
  const claimsEl = document.getElementById('inp-custom-claims');

  const tp = (typeEl && typeEl.value.trim()) || 'urn:custom:attestation:1';
  const fmt = (formatEl && formatEl.value.trim()) || 'dc+sd-jwt';
  const lines = (claimsEl && claimsEl.value.split('\n')) || [];

  const claims = [];
  for (let line of lines) {
    line = line.trim();
    if (!line) continue;
    try {
      const arr = JSON.parse(line);
      if (Array.isArray(arr) && arr.length > 0) {
        claims.push({
          name: arr.join(' › '),
          path: arr,
          pathJSON: JSON.stringify(arr),
          mandatory: false,
          checked: true
        });
        continue;
      }
    } catch(e) {}
    claims.push({
      name: line,
      path: [line],
      pathJSON: JSON.stringify([line]),
      mandatory: false,
      checked: true
    });
  }

  if (claims.length === 0) {
    claims.push({
      name: 'custom_claim',
      path: ['custom_claim'],
      pathJSON: JSON.stringify(['custom_claim']),
      mandatory: false,
      checked: true
    });
  }

  const attEntry = {
    id: 'att_' + Date.now() + '_' + Math.random().toString(36).substr(2, 4),
    doctype: tp,
    format: fmt,
    type: tp,
    label: tp,
    isCustom: true,
    loading: false,
    claims: claims
  };

  selectedAttestations.push(attEntry);
  closeCustomPane();
  if (typeEl) typeEl.value = '';
  if (claimsEl) claimsEl.value = '';
  renderAttestations();
}

function syncCredentialsJSON() {
  const creds = selectedAttestations.map(att => {
    const checked = att.claims.filter(c => c.checked);
    return {
      format: att.format,
      type: att.type,
      claims: checked.map(c => ({ path: c.path }))
    };
  });

  const jsonStr = JSON.stringify(creds);
  const hiddenEl = document.getElementById('inp-credentials-json');
  if (hiddenEl) hiddenEl.value = jsonStr;

  // Sync legacy inputs with first credential
  if (selectedAttestations.length > 0) {
    const first = selectedAttestations[0];
    const catEl = document.getElementById('inp-catalog-attestation');
    const fmtEl = document.getElementById('inp-cred-format');
    const tpEl = document.getElementById('inp-cred-type');
    if (catEl) catEl.value = first.isCustom ? '__custom__' : first.doctype;
    if (fmtEl) fmtEl.value = first.format;
    if (tpEl) tpEl.value = first.type;
  }
}

document.addEventListener('DOMContentLoaded', async function() {
  // Pre-fill existing service data if available
  const provInitEl = document.getElementById('initial-provided-data');
  if (provInitEl && provInitEl.textContent.trim()) {
    try {
      let provData = JSON.parse(provInitEl.textContent.trim());
      if (typeof provData === 'string') {
        provData = JSON.parse(provData);
      }
      if (provData && typeof provData === 'object') {
        // 1. Entitlements
        if (Array.isArray(provData.entitlements)) {
          provData.entitlements.forEach(val => {
            const chk = document.querySelector(`input[name="entitlements"][value="${CSS.escape(String(val))}"]`);
            if (chk) chk.checked = true;
          });
        }
        // 2. Sub-entitlements
        if (Array.isArray(provData.sub_entitlements)) {
          const customSub = [];
          provData.sub_entitlements.forEach(val => {
            const chk = document.querySelector(`input[name="sub_entitlements"][value="${CSS.escape(String(val))}"]`);
            if (chk) {
              chk.checked = true;
            } else if (val) {
              customSub.push(val);
            }
          });
          const txtArea = document.getElementById('inp-sub-ent-custom');
          if (txtArea && customSub.length > 0) {
            txtArea.value = customSub.join('\n');
          }
        }
        // 3. Entitlement sources
        if (provData.entitlement_sources) {
          if (provData.entitlement_sources.pid) {
            const el = document.querySelector('input[name="entitlement_source_pid"]');
            if (el) el.value = provData.entitlement_sources.pid;
          }
          if (provData.entitlement_sources.pub_eaa) {
            const el = document.querySelector('input[name="entitlement_source_pub_eaa"]');
            if (el) el.value = provData.entitlement_sources.pub_eaa;
          }
          if (provData.entitlement_sources.prb_eaa) {
            const el = document.querySelector('input[name="entitlement_source_prb_eaa"]');
            if (el) el.value = provData.entitlement_sources.prb_eaa;
          }
          if (provData.entitlement_sources.qeaa) {
            const el = document.querySelector('input[name="entitlement_source_qeaa"]');
            if (el) el.value = provData.entitlement_sources.qeaa;
          }
        }
        // 4. Provided attestations
        if (Array.isArray(provData.provided_attestations) && provData.provided_attestations.length > 0) {
          const provPicker = document.getElementById('select-add-provided-attestation');
          provData.provided_attestations.forEach(pa => {
            let isCustom = true;
            if (provPicker) {
              for (let i = 0; i < provPicker.options.length; i++) {
                const opt = provPicker.options[i];
                if (opt.getAttribute('data-format') === pa.format && opt.getAttribute('data-type') === pa.type) {
                  isCustom = false;
                  break;
                }
              }
            }
            if (!providedAttestations.some(a => a.format === pa.format && a.type === pa.type)) {
              providedAttestations.push({ format: pa.format, type: pa.type, isCustom: isCustom });
            }
          });
        }
      }
    } catch(e) {
      console.warn('Error parsing initial-provided-data:', e);
    }
  }

  renderProvidedAttestations();
  let initialCreds = [];
  const initEl = document.getElementById('initial-credentials-data');
  if (initEl && initEl.textContent.trim()) {
    try {
      initialCreds = JSON.parse(initEl.textContent.trim());
      if (typeof initialCreds === 'string') {
        initialCreds = JSON.parse(initialCreds);
      }
    } catch(e) {
      console.warn('Error parsing initial-credentials-data:', e);
    }
  }

  const picker = document.getElementById('select-add-attestation');

  if (Array.isArray(initialCreds) && initialCreds.length > 0) {
    for (const cred of initialCreds) {
      const doctype = cred.type;
      const format = cred.format || 'mso_mdoc';
      const existingPaths = (cred.claims || []).map(c => {
        if (Array.isArray(c.path)) return JSON.stringify(c.path);
        return JSON.stringify([c.path]);
      });

      let matchedOpt = null;
      if (picker) {
        for (let i = 0; i < picker.options.length; i++) {
          const opt = picker.options[i];
          if (opt.value === doctype || opt.getAttribute('data-type') === doctype) {
            matchedOpt = opt;
            break;
          }
        }
      }

      if (matchedOpt && matchedOpt.value !== '__custom__') {
        const docVal = matchedOpt.value;
        const fmt = matchedOpt.getAttribute('data-format') || format;
        const tp = matchedOpt.getAttribute('data-type') || doctype;
        const lbl = matchedOpt.getAttribute('data-label') || doctype;

        const attEntry = {
          id: 'att_' + Date.now() + '_' + Math.random().toString(36).substr(2, 4),
          doctype: docVal,
          format: fmt,
          type: tp,
          label: lbl,
          isCustom: false,
          loading: true,
          claims: []
        };
        selectedAttestations.push(attEntry);
        renderAttestations();

        try {
          const claims = await loadClaimsForAttestation(docVal, fmt);
          attEntry.claims = claims.map(c => ({
            ...c,
            checked: existingPaths.length === 0 ? c.mandatory : existingPaths.includes(c.pathJSON)
          }));
        } catch (err) {
          console.error('Error loading claims:', err);
        } finally {
          attEntry.loading = false;
          renderAttestations();
        }
      } else {
        const claims = (cred.claims || []).map(c => {
          const pathArr = Array.isArray(c.path) ? c.path : [c.path];
          return {
            name: pathArr.join(' › '),
            path: pathArr,
            pathJSON: JSON.stringify(pathArr),
            mandatory: false,
            checked: true
          };
        });
        const attEntry = {
          id: 'att_' + Date.now() + '_' + Math.random().toString(36).substr(2, 4),
          doctype: doctype,
          format: format,
          type: doctype,
          label: doctype,
          isCustom: true,
          loading: false,
          claims: claims
        };
        selectedAttestations.push(attEntry);
        renderAttestations();
      }
    }
  }
});

function hiddenFieldOf(form, name) {
  let inp = form.querySelector('input[name="' + name + '"]');
  if (!inp) {
    inp = document.createElement('input');
    inp.type = 'hidden';
    inp.name = name;
    form.appendChild(inp);
  }
  return inp;
}

function onExistingServiceChange(selectEl) {
  const opt = selectEl.options[selectEl.selectedIndex];
  const srvNameInp = document.getElementById('inp-srv-name');
  const policyInp = document.getElementById('inp-policy-url');
  const purposeFR = document.getElementById('inp-purpose-fr');
  const purposeEN = document.getElementById('inp-purpose-en');
  const srvIdInp = hiddenFieldOf(selectEl.form, 'service_id');
  // The intended use belongs to the service: a new service gets a use of its own (the server
  // names it), and an existing service brings its own.
  const useIdInp = hiddenFieldOf(selectEl.form, 'intended_use_id');

  if (opt.value === '__new__') {
    srvIdInp.value = '';
    useIdInp.value = '';
    if (srvNameInp) { srvNameInp.value = ''; srvNameInp.focus(); }
    if (policyInp) { policyInp.value = ''; }
    if (purposeFR) { purposeFR.value = ''; }
    if (purposeEN) { purposeEN.value = ''; }
    setDomainRows([]);
  } else {
    srvIdInp.value = opt.value;
    useIdInp.value = opt.dataset.use || '';
    if (srvNameInp && opt.dataset.name) srvNameInp.value = opt.dataset.name;
    if (policyInp && opt.dataset.policy) policyInp.value = opt.dataset.policy;
    if (purposeFR) purposeFR.value = opt.dataset.purposeFr || '';
    if (purposeEN) purposeEN.value = opt.dataset.purposeEn || '';
    const dnsStr = opt.dataset.dns || '';
    const dnsArr = dnsStr ? dnsStr.split(',').filter(Boolean) : [];
    setDomainRows(dnsArr);
  }
}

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
  div.innerHTML = html`<input class="input domain-input" type="text" name="dns_names[]" value="${val || ''}" placeholder="${I18N.t("newreq.js.domain_placeholder")}" pattern="^([a-z0-9]([a-z0-9\\-]*[a-z0-9])?\\.)+[a-z0-9]([a-z0-9\\-]*[a-z0-9])?$" style="font-family:monospace; font-size:13px;" data-on-change="sanitizeDomainInput"><button type="button" class="btn btn--tertiary btn--sm" data-action="removeDomainRow" title="${I18N.t("newreq.js.domain_delete")}" style="color:#ef4444; padding:6px 12px;">✕</button>`;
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

function setDomainRows(domainsList) {
  const container = document.getElementById('domains-list-container');
  if (!container) return;
  container.innerHTML = '';
  if (!domainsList || domainsList.length === 0) {
    addDomainRow('');
  } else {
    for (let i = 0; i < domainsList.length && i < 10; i++) {
      addDomainRow(domainsList[i]);
    }
  }
}

function getCurrentPaneIndex() {
  for (let i = 1; i <= 5; i++) {
    const pane = document.getElementById('step-pane-' + i);
    if (pane && pane.style.display !== 'none') {
      return i;
    }
  }
  return isExistingWRP ? 4 : 1;
}

function getPaneIndexForStep(step) {
  if (isExistingWRP) {
    if (step === 1 || step === 4) return 4;
    if (step === 2 || step === 5) return 5;
  }
  return step;
}

function getLogicalStep(paneIndex) {
  if (isExistingWRP) {
    return (paneIndex === 4) ? 1 : 2;
  }
  return paneIndex;
}

function getFieldLabel(field) {
  let labelText = '';
  if (field.id) {
    const lbl = document.querySelector('label[for="' + field.id + '"]');
    if (lbl) {
      const clone = lbl.cloneNode(true);
      clone.querySelectorAll('span, small, code').forEach(el => el.remove());
      labelText = clone.textContent.trim().replace(/[*:]+$/, '').trim();
    }
  }
  if (!labelText) {
    const parentGroup = field.closest('.input-group, .select-group, .upload-group');
    if (parentGroup) {
      const lbl = parentGroup.querySelector('label');
      if (lbl) {
        const clone = lbl.cloneNode(true);
        clone.querySelectorAll('span, small, code').forEach(el => el.remove());
        labelText = clone.textContent.trim().replace(/[*:]+$/, '').trim();
      }
    }
  }
  if (!labelText) {
    // A box wrapped in its label: the text of the label when it is short, else the heading of its block.
    const wrap = field.closest('label');
    if (wrap) {
      const clone = wrap.cloneNode(true);
      clone.querySelectorAll('input, select, textarea, small').forEach(el => el.remove());
      const text = clone.textContent.trim().replace(/\s+/g, ' ').replace(/[*:]+$/, '').trim();
      if (text && text.length <= 90) labelText = text;
    }
  }
  if (!labelText) {
    const block = field.closest('.card');
    const heading = block ? block.querySelector('h3, h4') : null;
    if (heading) labelText = heading.textContent.trim().replace(/[*:]+$/, '').trim();
  }
  if (!labelText) {
    labelText = field.getAttribute('placeholder') || I18N.t("newreq.js.required_field");
  }
  return labelText;
}

// kind says what the second line asks for: "missing" (fill in the field), "invalid" (correct the
// value) or "none" (no second line).
function showStepError(pane, message, kind) {
  clearStepErrors();
  kind = kind || 'invalid';
  const hint = kind === 'missing' ? tEsc("newreq.js.fill_required") : (kind === 'invalid' ? tEsc("newreq.js.fix_invalid") : '');
  if (!pane) return;

  const banner = document.createElement('div');
  banner.className = 'step-error-banner card p-3 mb-3';
  banner.setAttribute('role', 'alert');
  banner.style.background = '#fef2f2';
  banner.style.border = '1.5px solid #ef4444';
  banner.style.borderRadius = '8px';
  banner.style.display = 'flex';
  banner.style.alignItems = 'center';
  banner.style.gap = '10px';
  banner.style.color = '#991b1b';
  banner.innerHTML = html`<span style="font-size:20px; flex-shrink:0;">⚠️</span>
    <div>
      <strong style="font-size:14px; display:block; color:#b91c1c;">${message}</strong>
      ${hint ? html`<span class="text-xs" style="color:#991b1b;">${hint}</span>` : ''}
    </div>`;

  pane.insertBefore(banner, pane.firstChild);
}

function clearStepErrors() {
  document.querySelectorAll('.step-error-banner').forEach(el => el.remove());
}

function showInvalidField(field) {
  if (!field) return;
  const pane = field.closest('.step-pane');
  let paneNum = 1;
  if (pane && pane.id) {
    const m = pane.id.match(/step-pane-(\d+)/);
    if (m) paneNum = parseInt(m[1], 10);
  } else if (isExistingWRP) {
    paneNum = 4;
  }

  activatePane(paneNum);

  const label = getFieldLabel(field);
  const logicalStep = getLogicalStep(paneNum);
  // A value that is there but wrong is not reported as missing.
  const missing = !field.validity || field.validity.valueMissing;
  const errorMsg = I18N.t(missing ? "newreq.js.missing_field" : "newreq.js.invalid_field", label, logicalStep);
  showStepError(pane || document.getElementById('step-pane-' + paneNum), errorMsg, missing ? 'missing' : 'invalid');

  setTimeout(function() {
    try {
      field.scrollIntoView({ behavior: 'smooth', block: 'center' });
    } catch (_) {}
    try {
      field.focus();
    } catch (_) {}
    try {
      field.reportValidity();
    } catch (_) {}
  }, 50);
}

function updateSummary() {
  const sumLegalName = document.getElementById('sum-legal-name');
  const inpLegalName = document.getElementById('inp-legal-name');
  if (sumLegalName && inpLegalName) sumLegalName.textContent = inpLegalName.value || '-';

  const sumId = document.getElementById('sum-id');
  const inpIdType = document.getElementById('inp-id-type');
  const inpIdVal = document.getElementById('inp-id-value');
  if (sumId) sumId.textContent = (((inpIdType ? inpIdType.value : '') + ' ' + (inpIdVal ? inpIdVal.value : ''))).trim() || '-';

  const sumRep = document.getElementById('sum-rep');
  const inpRepName = document.getElementById('inp-rep-name');
  const inpRepRole = document.getElementById('inp-rep-role');
  if (sumRep) sumRep.textContent = (inpRepName && inpRepName.value ? inpRepName.value : '-') + ' (' + (inpRepRole && inpRepRole.value ? inpRepRole.value : '-') + ')';

  const sumSrv = document.getElementById('sum-srv');
  const inpSrv = document.getElementById('inp-srv-name');
  if (sumSrv && inpSrv) sumSrv.textContent = inpSrv.value || '-';

  // Entitlements
  const sumEnts = document.getElementById('sum-entitlements');
  if (sumEnts) {
    const checkedEnts = Array.from(document.querySelectorAll('input[name="entitlements"]:checked')).map(cb => cb.value);
    if (checkedEnts.length === 0) {
      sumEnts.innerHTML = html`<span class="text-muted text-xs">${tEsc("newreq.js.sum_no_entitlement")}</span>`;
    } else {
      sumEnts.innerHTML = html`${checkedEnts.map(ent =>
        html`<span class="badge" style="background:#e0e7ff; color:#3730a3; font-size:12px; font-weight:600; padding:3px 10px; border-radius:6px;">${ent}</span>`
      )}`;
    }
  }

  // Provided attestations
  const sumProv = document.getElementById('sum-provided-attestations');
  if (sumProv) {
    if (providedAttestations.length === 0) {
      sumProv.innerHTML = html`<span class="text-muted text-xs">${tEsc("newreq.js.sum_no_provided")}</span>`;
    } else {
      sumProv.innerHTML = html`${providedAttestations.map(att => {
        const badge = att.isCustom ?
          html`<span class="badge" style="background:#fef3c7; color:#92400e; font-size:11px; font-weight:700; padding:2px 8px; border-radius:4px; border:1px solid #fde68a;">${tEsc("newreq.js.badge_off_catalogue")}</span>` :
          html`<span class="badge" style="background:#dcfce7; color:#166534; font-size:11px; font-weight:700; padding:2px 8px; border-radius:4px;">${tEsc("newreq.js.badge_catalogue")}</span>`;
        return html`<div class="card p-2" style="background:#ffffff; border:1px solid #bbf7d0; border-radius:6px; display:flex; align-items:center; gap:8px;">
          <span class="badge" style="background:#dcfce7; color:#166534; font-size:11px; font-weight:700; padding:2px 8px; border-radius:4px;">${att.format}</span>
          <code style="font-size:12px; font-weight:600; color:#166534; flex:1;">${att.type}</code>
          ${badge}
        </div>`;
      })}`;
    }
  }

  // Requested attestations & block visibility
  const spCheckbox = document.getElementById('ent-sp');
  const isSP = spCheckbox ? spCheckbox.checked : false;
  const sumReqBlock = document.getElementById('sum-requested-block');
  if (sumReqBlock) {
    sumReqBlock.style.display = isSP ? '' : 'none';
  }

  const sumCreds = document.getElementById('sum-credentials');
  if (sumCreds && isSP) {
    if (selectedAttestations.length === 0) {
      sumCreds.innerHTML = html`<span class="text-muted">${tEsc("newreq.js.sum_no_attestation")}</span>`;
    } else {
      sumCreds.innerHTML = html`${selectedAttestations.map(att => {
        const checked = att.claims.filter(c => c.checked);
        return html`<div class="card p-2" style="background:#ffffff; border:1px solid #e2e8f0; border-radius:6px;">
          <div style="display:flex; justify-content:space-between; align-items:center;">
            <strong style="font-size:13px; color:#00057B;">${att.label}</strong>
            <span class="text-xs" style="background:#e0f2fe; color:#0369a1; padding:2px 8px; border-radius:10px; font-weight:600;">${att.format}</span>
          </div>
          <div class="text-xs text-muted mt-1">
            ${nHTML("newreq.js.sum_attr_selected", checked.length, att.type || att.doctype)}
          </div>
          <div class="mt-1" style="display:flex; flex-wrap:wrap; gap:4px;">
            ${checked.map(c => html`<span style="font-size:11px; background:#f1f5f9; padding:2px 6px; border-radius:4px;">${c.name}</span>`)}
          </div>
        </div>`;
      })}`;
    }
  }
}

function activatePane(activePaneIndex) {
  clearStepErrors();
  for (let i = 1; i <= 5; i++) {
    const pane = document.getElementById('step-pane-' + i);
    if (pane) {
      pane.style.display = (i === activePaneIndex) ? 'block' : 'none';
    }
  }

  // Update stepper state
  const logicalStep = getLogicalStep(activePaneIndex);
  const totalSteps = isExistingWRP ? 2 : 5;

  // A single heading "Step n of m: title" (language-specific typography).
  const headingEl = document.getElementById('stepper-heading');
  const nextEl = document.getElementById('stepper-next');

  if (headingEl) headingEl.textContent = I18N.t("newreq.js.step_heading", logicalStep, totalSteps, stepTitles[logicalStep - 1] || '');
  if (nextEl) nextEl.textContent = (logicalStep < totalSteps) ? stepTitles[logicalStep] : I18N.t("newreq.js.step_end");

  // Update summary if going to step 5 (or step 2 when ExistingWRP)
  if (activePaneIndex === 5) {
    updateSummary();
    runCatalogPreCheck();
  }

  window.scrollTo({ top: 0, behavior: 'smooth' });
}

function verifyLuhnJS(numStr) {
  if (!/^\d+$/.test(numStr)) return false;
  let sum = 0;
  let alternate = false;
  for (let i = numStr.length - 1; i >= 0; i--) {
    let n = parseInt(numStr.charAt(i), 10);
    if (alternate) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alternate = !alternate;
  }
  return sum % 10 === 0;
}

async function validateStep1Identifier(pane) {
  const countryEl = document.getElementById('inp-country');
  const typeEl = document.getElementById('inp-id-type');
  const valEl = document.getElementById('inp-id-value');
  if (!countryEl || !typeEl || !valEl) return true;

  const country = (countryEl.value || 'FR').trim().toUpperCase();
  const idType = (typeEl.value || '').trim().toUpperCase();
  if (!idType) {
    showStepError(pane, I18N.t("newreq.js.id_type_required"), 'missing');
    return false;
  }
  const rawVal = valEl.value.trim();
  const cleanVal = rawVal.replace(/\s+/g, '');
  const upperVal = cleanVal.toUpperCase();

  if (upperVal.startsWith(country + '-' + idType + '-') || upperVal.startsWith('FR-SIREN-') || upperVal.startsWith('FR-NTR-')) {
    showStepError(pane, I18N.t("newreq.js.id_prefixed", idType, country + '-' + idType + '-...'));
    return false;
  }

  if (country === 'FR' && (idType === 'SIREN' || idType === 'NTR')) {
    const m = cleanVal.match(/^(?:FR)?(\d{9})$/i);
    if (!m) {
      showStepError(pane, I18N.t("newreq.js.siren_format"));
      return false;
    }
    const digits = m[1];
    if (!verifyLuhnJS(digits)) {
      showStepError(pane, I18N.t("newreq.js.siren_luhn"));
      return false;
    }

    try {
      const resp = await fetch('/api/v1/ui/identifier-check?country=' + encodeURIComponent(country) + '&type=' + encodeURIComponent(idType) + '&value=' + encodeURIComponent(digits));
      if (resp.ok) {
        const data = await resp.json();
        if (data.exists && (data.status === 'REGISTERED' || data.status === 'SUSPENDED')) {
          showStepError(pane, I18N.t("newreq.js.org_registered"));
          return false;
        }
        if (data.exists && data.status === 'CANCELLED') {
          showStepError(pane, I18N.t("newreq.js.org_cancelled"));
          return false;
        }
        if (data.pending_request) {
          showStepError(pane, I18N.t("newreq.js.request_pending"));
          return false;
        }
      }
    } catch (e) {
      console.warn("Live identifier check unavailable:", e);
    }
  }

  return true;
}

async function goToStep(step) {
  const currentPaneIndex = getCurrentPaneIndex();
  const targetPaneIndex = getPaneIndexForStep(step);

  // 1. Per-step validation: the "Next" button checks the fields of the current step-pane
  // (checkValidity on its fields; reportValidity on the first invalid one) and does not advance while there is an error.
  // The "Previous" button is always allowed.
  if (targetPaneIndex > currentPaneIndex) {
    const currentPane = document.getElementById('step-pane-' + currentPaneIndex);
    if (currentPane) {
      const controls = Array.from(currentPane.querySelectorAll('input, select, textarea'));
      for (const ctrl of controls) {
        if (ctrl.disabled) continue;
        if (!ctrl.checkValidity()) {
          showInvalidField(ctrl);
          return false;
        }
      }

      if (currentPaneIndex === 1 && !isExistingWRP) {
        const ok = await validateStep1Identifier(currentPane);
        if (!ok) return false;
      }

      // The services step does not let go without an entitlement, and without an attestation for a
      // service provider (the server refuses both anyway).
      if (currentPaneIndex === 4) {
        if (document.querySelectorAll('input[name="entitlements"]:checked').length === 0) {
          showStepError(currentPane, I18N.t("newreq.js.entitlement_required"), 'none');
          return false;
        }
        const sp = document.getElementById('ent-sp');
        if (sp && sp.checked && !selectedAttestations.some(att => (att.claims || []).some(c => c.checked))) {
          showStepError(currentPane, I18N.t("newreq.js.attestation_required"), 'none');
          return false;
        }
      }
    }
  }

  activatePane(targetPaneIndex);
  return true;
}
window.goToStep = goToStep;

async function runCatalogPreCheck() {
  const box = document.getElementById('catalog-precheck-box');
  const content = document.getElementById('catalog-precheck-content');
  const submitBtn = document.getElementById('btn-submit-wizard');
  if (!box || !content) return;

  box.style.display = 'block';
  box.style.background = '#f8fafc';
  box.style.border = '1px solid #cbd5e1';
  content.innerHTML = html`<div style="display:flex; align-items:center; gap:8px;">
    <span style="font-size:16px;">🔄</span>
    <span class="text-sm">${tEsc("newreq.js.precheck_running")}</span>
  </div>`;

  const credsPayload = [];
  selectedAttestations.forEach((att, idx) => {
    const checked = (att.claims || []).filter(c => c.checked);
    if (checked.length > 0) {
      const isMdoc = (att.format === 'mso_mdoc');
      credsPayload.push({
        id: "cred_" + idx,
        format: att.format || "mso_mdoc",
        meta: {
          doctype_value: isMdoc ? (att.doctype || att.type) : undefined,
          vct_values: !isMdoc ? [att.type || att.doctype] : undefined
        },
        claims: checked.map((c, cIdx) => ({
          id: "cl_" + cIdx,
          path: c.path
        }))
      });
    }
  });

  const spCheckbox = document.getElementById('ent-sp');
  const isSP = spCheckbox ? spCheckbox.checked : false;

  if (!isSP) {
    if (providedAttestations.length === 0) {
      box.style.background = '#fffbeb';
      box.style.border = '1.5px solid #f59e0b';
      content.innerHTML = html`<div class="text-sm" style="color:#b45309;">⚠️ ${tEsc("newreq.js.precheck_issuer_none")}</div>`;
      if (submitBtn) submitBtn.disabled = true;
      return;
    }
    box.style.background = '#f0fdf4';
    box.style.border = '1.5px solid #22c55e';
    content.innerHTML = html`<div style="display:flex; align-items:flex-start; gap:10px;">
      <span style="font-size:20px;">✅</span>
      <div>
        <strong style="font-size:14px; color:#15803d; display:block; margin-bottom:2px;">${tEsc("newreq.js.precheck_issuer_ok_title")}</strong>
        <div class="text-xs" style="color:#166534;">${I18N.n("newreq.js.precheck_issuer_ok_text", providedAttestations.length)}</div>
      </div>
    </div>`;
    if (submitBtn) submitBtn.disabled = false;
    return;
  }

  if (credsPayload.length === 0) {
    box.style.background = '#fffbeb';
    box.style.border = '1.5px solid #f59e0b';
    content.innerHTML = html`<div class="text-sm" style="color:#b45309;">⚠️ ${tEsc("newreq.js.precheck_no_selection", getLogicalStep(4))}</div>`;
    if (submitBtn) submitBtn.disabled = true;
    return;
  }

  try {
    const resp = await fetch('/api/catalog/validate', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        // The token of the session, from the form of the page (a session cookie authenticates this call).
        'X-CSRF-Token': (document.querySelector('input[name="csrf_token"]') || {}).value || ''
      },
      body: JSON.stringify({ credentials: credsPayload })
    });

    if (!resp.ok) {
      throw new Error("HTTP " + resp.status);
    }

    const data = await resp.json();
    if (data.valid) {
      box.style.background = '#f0fdf4';
      box.style.border = '1.5px solid #22c55e';
      content.innerHTML = html`<div style="display:flex; align-items:flex-start; gap:10px;">
        <span style="font-size:20px;">✅</span>
        <div>
          <strong style="font-size:14px; color:#15803d; display:block; margin-bottom:2px;">${tEsc("newreq.js.precheck_ok_title")}</strong>
          <div class="text-xs" style="color:#166534;">${tEsc("newreq.js.precheck_ok_text", credsPayload.length)}</div>
        </div>
      </div>`;
      if (submitBtn) submitBtn.disabled = false;
    } else {
      const errors = [];
      (data.credentials || []).forEach(vc => {
        if (!vc.known_doctype) {
          errors.push(tHTML("newreq.js.err_unknown_doctype", vc.doctype));
        } else if (!vc.format_matches) {
          errors.push(tHTML("newreq.js.err_format", vc.doctype));
        }
        (vc.claims || []).forEach(cl => {
          if (cl.status === 'invalid_path') {
            errors.push(tHTML("newreq.js.err_invalid_path", JSON.stringify(cl.path), vc.doctype));
          } else if (cl.status === 'unknown_claim') {
            errors.push(tHTML("newreq.js.err_unknown_claim", JSON.stringify(cl.path), vc.doctype));
          }
        });
      });

      box.style.background = '#fef2f2';
      box.style.border = '1.5px solid #ef4444';
      content.innerHTML = html`<div style="display:flex; align-items:flex-start; gap:10px;">
        <span style="font-size:20px;">❌</span>
        <div style="flex:1;">
          <strong style="font-size:14px; color:#b91c1c; display:block; margin-bottom:2px;">${tEsc("newreq.js.precheck_fail_title")}</strong>
          <div class="text-xs mb-2" style="color:#991b1b;">${tEsc("newreq.js.precheck_fail_intro")}</div>
          <ul class="text-xs mb-2" style="padding-left:16px; color:#991b1b;">
            ${errors.map(e => html`<li>${e}</li>`)}
          </ul>
          <div class="text-xs" style="color:#b91c1c; font-weight:700;">
            👉 ${tEsc("newreq.js.precheck_fail_hint", getLogicalStep(4))}
          </div>
        </div>
      </div>`;
      if (submitBtn) submitBtn.disabled = true;
    }
  } catch (err) {
    box.style.background = '#fffbeb';
    box.style.border = '1px solid #f59e0b';
    content.innerHTML = html`<div class="text-sm" style="color:#b45309;">⚠️ ${tEsc("newreq.js.precheck_unreachable", err.message)}</div>`;
    if (submitBtn) submitBtn.disabled = false;
  }
}

document.addEventListener('DOMContentLoaded', function() {
  toggleServiceProviderFields();
  const form = document.getElementById('wizard-form');
  if (form) {
    let isHandlingInvalid = false;

    // Enter in a field does what the "Next" button does (checks of the step included): it never
    // sends the form from a step before the last one, and never skips a step.
    form.addEventListener('keydown', function(e) {
      if (e.key !== 'Enter' || e.isComposing) return;
      const t = e.target;
      if (!t || t.tagName === 'TEXTAREA' || t.tagName === 'BUTTON' || t.tagName === 'SUMMARY' || t.type === 'submit' || t.type === 'button') return;
      const current = getCurrentPaneIndex();
      const last = 5;
      if (current >= last) return;
      e.preventDefault();
      goToStep(getLogicalStep(current) + 1);
    });

    // 2. Intercept the invalid event in the capture phase
    form.addEventListener('invalid', function(e) {
      e.preventDefault();
      if (!isHandlingInvalid) {
        isHandlingInvalid = true;
        showInvalidField(e.target);
        setTimeout(function() { isHandlingInvalid = false; }, 300);
      }
    }, true);

    // 2. Intercept the submit event
    form.addEventListener('submit', function(e) {
      syncCredentialsJSON();
      const submitBtn = document.getElementById('btn-submit-wizard');
      if (submitBtn && submitBtn.disabled) {
        e.preventDefault();
        alert(I18N.t("newreq.js.submit_blocked", getLogicalStep(5)));
        return false;
      }

      if (!form.checkValidity()) {
        e.preventDefault();
        const allControls = Array.from(form.querySelectorAll('input, select, textarea'));
        const firstInvalid = allControls.find(c => !c.disabled && !c.checkValidity());
        if (firstInvalid) {
          showInvalidField(firstInvalid);
        }
        return false;
      }
    });

    const submitBtn = document.getElementById('btn-submit-wizard');
    if (submitBtn) {
      submitBtn.addEventListener('click', function(e) {
        if (!form.checkValidity()) {
          e.preventDefault();
          const allControls = Array.from(form.querySelectorAll('input, select, textarea'));
          const firstInvalid = allControls.find(c => !c.disabled && !c.checkValidity());
          if (firstInvalid) {
            showInvalidField(firstInvalid);
          }
        }
      });
    }
  }
});

// Handlers named by the data-action and data-on-change attributes of the page
// (dispatched by the delegated listeners of app.js).
(function () {
  var actions = (window.RegistrarActions = window.RegistrarActions || {});
  actions.addDomainRow = function () { addDomainRow(); };
  actions.removeDomainRow = function (el) { removeDomainRow(el); };
  actions.sanitizeDomainInput = function (el) { sanitizeDomainInput(el); };
  actions.onExistingServiceChange = function (el) { onExistingServiceChange(el); };
  actions.toggleServiceProviderFields = function () { toggleServiceProviderFields(); };
  actions.addProvidedFromPicker = function () { addProvidedFromPicker(); };
  actions.closeCustomProvidedPane = function () { closeCustomProvidedPane(); };
  actions.confirmAddCustomProvidedAttestation = function () { confirmAddCustomProvidedAttestation(); };
  actions.addAttestationFromPicker = function () { addAttestationFromPicker(); };
  actions.closeCustomPane = function () { closeCustomPane(); };
  actions.confirmAddCustomAttestation = function () { confirmAddCustomAttestation(); };
})();

// After a refusal the page is shown again with what was typed (never the file). The values come
// from the server as a document; each control of the form takes back the value of its name.
document.addEventListener('DOMContentLoaded', function() {
  const el = document.getElementById('retained-form-data');
  const form = document.getElementById('wizard-form');
  if (!el || !form || !el.textContent.trim()) return;
  let values;
  try {
    values = JSON.parse(el.textContent.trim());
  } catch (e) {
    return;
  }
  if (!values || typeof values !== 'object' || !Object.keys(values).length) return;

  if (Array.isArray(values['dns_names[]']) && values['dns_names[]'].length) {
    setDomainRows(values['dns_names[]']);
  }
  form.querySelectorAll('input, select, textarea').forEach(ctrl => {
    const name = ctrl.name;
    if (!name || name === 'dns_names[]' || ctrl.type === 'hidden' || ctrl.type === 'file' || ctrl.type === 'password') return;
    if (!Object.prototype.hasOwnProperty.call(values, name)) return;
    const list = Array.isArray(values[name]) ? values[name] : [];
    if (ctrl.type === 'checkbox' || ctrl.type === 'radio') {
      ctrl.checked = list.indexOf(ctrl.value) !== -1;
      ctrl.dispatchEvent(new Event('change', { bubbles: true }));
    } else if (list.length) {
      ctrl.value = list[0];
    }
  });
  toggleServiceProviderFields();

  // The form comes back at the step that holds the fault of the refusal.
  const step = parseInt(el.getAttribute('data-step') || '0', 10);
  if (step > 0 && document.getElementById('step-pane-' + step)) {
    activatePane(step);
  }
});
