// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api

import (
	"encoding/json"
	"fmt"
	stdhtml "html"
	"log"
	"net/http"
	"strings"

	"eudi-registrar/pkg/i18n"
	"eudi-registrar/spec/ts5"

	"gopkg.in/yaml.v3"
)

// HandleOpenAPIJSON serves the OpenAPI specification dynamically configured with the current publicURL.
func (h *APIHandler) HandleOpenAPIJSON(w http.ResponseWriter, r *http.Request) {
	// The description is embedded in the binary and does not change: it is parsed and encoded
	// once, not on each call.
	h.openAPIOnce.Do(func() {
		var doc map[string]any
		if err := yaml.Unmarshal(ts5.OpenAPI, &doc); err != nil {
			h.openAPIErr = err
			return
		}
		// Update server URL to match current publicURL
		doc["servers"] = []map[string]any{
			{"url": h.publicURL, "description": "Relying party register API of this registrar"},
		}
		h.openAPIJSON, h.openAPIErr = json.Marshal(doc)
	})
	if h.openAPIErr != nil {
		log.Printf("api: the embedded openapi.yml cannot be served: %v", h.openAPIErr)
		http.Error(w, "The API description is not available", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	_, _ = w.Write(append(append([]byte{}, h.openAPIJSON...), '\n'))
}

// HandleOpenAPIDocs serves the interactive HTML documentation for the TS5 API.
func (h *APIHandler) HandleOpenAPIDocs(w http.ResponseWriter, r *http.Request) {
	// The documentation page lives at /api only: an unknown path under /api/ is not found, so
	// that a client calling a route that does not exist gets an error and not a page.
	if r.URL.Path != "/api" && r.URL.Path != "/api/" {
		http.NotFound(w, r)
		return
	}
	html := fmt.Sprintf(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>EUDI Registrar API – TS5 documentation & CIR 2025/848</title>
  <style>
    :root {
      --bg: #0f172a;
      --bg-card: #1e293b;
      --border: #334155;
      --text: #f8fafc;
      --text-muted: #94a3b8;
      --primary: #3b82f6;
      --primary-hover: #2563eb;
      --accent: #10b981;
      --warn: #f59e0b;
      --danger: #ef4444;
      --code-bg: #090d16;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;
      background-color: var(--bg);
      color: var(--text);
      line-height: 1.6;
      padding: 2rem 1.5rem;
    }
    code, pre {
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, 'Liberation Mono', 'Courier New', monospace;
    }
    .container { max-width: 1100px; margin: 0 auto; }
    header {
      margin-bottom: 2.5rem;
      border-bottom: 1px solid var(--border);
      padding-bottom: 1.5rem;
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      flex-wrap: wrap;
      gap: 1rem;
    }
    h1 { font-size: 1.85rem; font-weight: 700; color: #fff; margin-bottom: 0.5rem; }
    .badge {
      display: inline-block;
      padding: 0.25rem 0.65rem;
      font-size: 0.75rem;
      font-weight: 600;
      border-radius: 9999px;
      background: rgba(59, 130, 246, 0.2);
      color: #60a5fa;
      border: 1px solid rgba(59, 130, 246, 0.3);
    }
    .badge-jws {
      background: rgba(16, 185, 129, 0.2);
      color: #34d399;
      border: 1px solid rgba(16, 185, 129, 0.3);
    }
    .links { display: flex; gap: 0.75rem; margin-top: 0.5rem; }
    .btn {
      display: inline-flex;
      align-items: center;
      padding: 0.5rem 1rem;
      border-radius: 6px;
      font-size: 0.875rem;
      font-weight: 500;
      text-decoration: none;
      transition: all 0.15s ease;
      background: var(--bg-card);
      color: var(--text);
      border: 1px solid var(--border);
    }
    .btn:hover { border-color: var(--primary); color: #fff; }
    .btn-primary { background: var(--primary); color: #fff; border-color: var(--primary); }
    .btn-primary:hover { background: var(--primary-hover); }

    .notice {
      background: rgba(30, 41, 59, 0.6);
      border-left: 4px solid var(--accent);
      padding: 1rem 1.25rem;
      border-radius: 4px;
      margin-bottom: 2rem;
      font-size: 0.9rem;
    }
    .notice strong { color: #fff; }

    .endpoint-card {
      background: var(--bg-card);
      border: 1px solid var(--border);
      border-radius: 8px;
      margin-bottom: 1.5rem;
      overflow: hidden;
    }
    .endpoint-header {
      padding: 1rem 1.25rem;
      display: flex;
      align-items: center;
      gap: 1rem;
      border-bottom: 1px solid var(--border);
      background: rgba(15, 23, 42, 0.4);
    }
    .method-get {
      background: #0284c7;
      color: #fff;
      font-weight: 700;
      font-size: 0.8rem;
      padding: 0.25rem 0.6rem;
      border-radius: 4px;
      font-family: 'JetBrains Mono', monospace;
    }
    .endpoint-path {
      font-family: 'JetBrains Mono', monospace;
      font-weight: 600;
      color: #fff;
      font-size: 1rem;
    }
    .endpoint-summary {
      color: var(--text-muted);
      font-size: 0.875rem;
      margin-left: auto;
    }
    .endpoint-body { padding: 1.25rem; }
    .endpoint-body p { margin-bottom: 1rem; font-size: 0.9rem; color: #cbd5e1; }
    
    table { width: 100%%; border-collapse: collapse; margin-bottom: 1rem; font-size: 0.85rem; }
    th, td { text-align: left; padding: 0.6rem 0.75rem; border-bottom: 1px solid var(--border); }
    th { color: var(--text-muted); font-weight: 600; background: rgba(0,0,0,0.2); }
    code { font-family: 'JetBrains Mono', monospace; font-size: 0.85em; background: var(--code-bg); padding: 0.15rem 0.35rem; border-radius: 4px; color: #38bdf8; }
    pre { background: var(--code-bg); padding: 1rem; border-radius: 6px; overflow-x: auto; font-family: 'JetBrains Mono', monospace; font-size: 0.85rem; margin-top: 0.5rem; border: 1px solid var(--border); }
    footer { text-align: center; color: var(--text-muted); font-size: 0.85rem; margin-top: 3rem; border-top: 1px solid var(--border); padding-top: 1.5rem; }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <h1>EUDI Registrar API</h1>
        <p style="color: var(--text-muted); font-size: 0.95rem;">
          Built to follow the <strong>ARF TS5 v1.5</strong> architecture and <strong>Implementing Regulation (EU) 2025/848</strong> (as amended by 2026/1730).
        </p>
        <div style="margin-top: 0.5rem; display: flex; gap: 0.5rem;">
          <span class="badge">TS5 v1.5</span>
          <span class="badge badge-jws">JWS ES256 / typ: JWT</span>
          <span class="badge" style="background: rgba(168, 85, 247, 0.2); color: #c084fc; border-color: rgba(168, 85, 247, 0.3);">Whitelisted Public Projection</span>
        </div>
      </div>
      <div class="links">
        <a href="/.well-known/jwks.json" class="btn" target="_blank">JWKS keys</a>
        <a href="/api/openapi.json" class="btn btn-primary" target="_blank">OpenAPI 3.1 Spec (JSON)</a>
      </div>
    </header>

    <div class="notice">
      <strong>What the software does:</strong><br>
      • Responses are signed as JWS with <code>alg: ES256</code> and <code>typ: "JWT"</code>, and carry the <code>x5c</code> chain of the registrar's signing key.<br>
      • HTTP header <code>x-jku-url</code> pointing to <a href="%s/.well-known/jwks.json" style="color:#38bdf8;"><code>%s/.well-known/jwks.json</code></a>.<br>
      • The public record leaves out the physical address and the internal data (legal representative, supporting documents, review reasons): the responses are built from a list of fields that may be published (Annex I §4).
    </div>

    <!-- Endpoint 1 -->
    <div class="endpoint-card">
      <div class="endpoint-header">
        <span class="method-get">GET</span>
        <span class="endpoint-path">/wrp</span>
        <span class="endpoint-summary">Search and paginated list of WRPs</span>
      </div>
      <div class="endpoint-body">
        <p>Returns the list of registered relying parties, with multi-criteria filters, partial matching and cursor pagination.</p>
        <table>
          <thead>
            <tr><th>Parameter</th><th>Type</th><th>Description</th></tr>
          </thead>
          <tbody>
            <tr><td><code>legalname</code></td><td>string</td><td>Partial match on the official name (e.g. <code>acm</code> finds <code>Acme Bank & Trust</code>).</td></tr>
            <tr><td><code>identifier</code></td><td>string</td><td>Partial match on the WRP identifier or national number (SIREN, VAT...).</td></tr>
            <tr><td><code>country</code></td><td>string</td><td>ISO 3166-1 alpha-2 country code (e.g. <code>FR</code>, <code>EL</code>).</td></tr>
            <tr><td><code>entitlement</code></td><td>string</td><td>Filter on one of the 10 entitlements (e.g. <code>Service_Provider</code>, <code>PID_Provider</code>).</td></tr>
            <tr><td><code>subentitlement</code></td><td>string</td><td>Filter on a sector sub-entitlement.</td></tr>
            <tr><td><code>policy</code></td><td>string</td><td>URL, or part of the URL, of the privacy policy.</td></tr>
            <tr><td><code>usesintermediary</code></td><td>string</td><td>Identifier of the technical intermediary used.</td></tr>
            <tr><td><code>isintermediary</code></td><td>boolean</td><td>Filters entities that have intermediary status (<code>true</code> / <code>false</code>).</td></tr>
            <tr><td><code>serviceidentifier</code></td><td>string</td><td>Filter by the technical identifier of a service.</td></tr>
            <tr><td><code>isolateService</code></td><td>boolean</td><td>If <code>true</code>, isolates the matching service in the WRP object.</td></tr>
            <tr><td><code>limit</code></td><td>integer</td><td>Number of results per page (default: 20, max: 100).</td></tr>
            <tr><td><code>cursor</code></td><td>string</td><td>The <code>next_cursor</code> of the previous page, to be passed back unchanged. It stays valid when its organisation leaves the list; a cursor that was not issued by this list is refused with <code>400</code> (<code>invalid_cursor</code>).</td></tr>
          </tbody>
        </table>
        <strong>cURL example:</strong>
        <pre>curl -i "%s/wrp?legalname=acm"</pre>
      </div>
    </div>

    <!-- Endpoint 2 -->
    <div class="endpoint-card">
      <div class="endpoint-header">
        <span class="method-get">GET</span>
        <span class="endpoint-path">/wrp/{identifier}</span>
        <span class="endpoint-summary">Full public record of a WRP</span>
      </div>
      <div class="endpoint-body">
        <p>Returns the public record of the WRP, signed as a JWS. Suspended and cancelled entities remain available with their explicit status (<code>REGISTERED</code>, <code>SUSPENDED</code>, <code>CANCELLED</code>).</p>
        <strong>cURL example:</strong>
        <pre>curl -i "%s/wrp/FR-SIREN-000000018"</pre>
      </div>
    </div>

    <!-- Endpoint 3 -->
    <div class="endpoint-card">
      <div class="endpoint-header">
        <span class="method-get">GET</span>
        <span class="endpoint-path">/wrp/{identifier}/services/{serviceidentifier}</span>
        <span class="endpoint-summary">Single service of a WRP</span>
      </div>
      <div class="endpoint-body">
        <p>Returns the WRP record restricted to the requested service only (as in TS5 openapi.yml line 520).</p>
        <strong>cURL example:</strong>
        <pre>curl -i "%s/wrp/FR-SIREN-000000018/services/srv-acme-onboarding"</pre>
      </div>
    </div>

    <!-- Endpoint 4 -->
    <div class="endpoint-card">
      <div class="endpoint-header">
        <span class="method-get">GET</span>
        <span class="endpoint-path">/wrp/check-intended-use</span>
        <span class="endpoint-summary">Validity check of an intended use</span>
      </div>
      <div class="endpoint-body">
        <p>Lets a wallet or a verifier check whether a declared use is registered and active. Returns <code>{"isRegistered": false, "valid": false}</code> if the WRP is suspended or cancelled.</p>
        <table>
          <thead>
            <tr><th>Parameter</th><th>Type</th><th>Description</th></tr>
          </thead>
          <tbody>
            <tr><td><code>identifier</code></td><td>string (required)</td><td>Identifier of the WRP.</td></tr>
            <tr><td><code>serviceidentifier</code></td><td>string</td><td>Identifier of the service.</td></tr>
            <tr><td><code>intendeduseidentifier</code></td><td>string</td><td>Identifier of the intended use.</td></tr>
            <tr><td><code>credentialformat</code></td><td>string</td><td>Expected format (e.g. <code>dc+sd-jwt</code>, <code>mso_mdoc</code>).</td></tr>
            <tr><td><code>claimpath</code></td><td>string</td><td>Requested attribute (e.g. <code>family_name</code>).</td></tr>
          </tbody>
        </table>
        <strong>cURL example:</strong>
        <pre>curl -i "%s/wrp/check-intended-use?identifier=FR-SIREN-000000018&serviceidentifier=srv-acme-onboarding&intendeduseidentifier=iuse-account-opening-01"</pre>
      </div>
    </div>

    <!-- Endpoint 5 -->
    <div class="endpoint-card">
      <div class="endpoint-header">
        <span class="method-get">GET</span>
        <span class="endpoint-path">/.well-known/jwks.json</span>
        <span class="endpoint-summary">Registrar public keys (JWKS)</span>
      </div>
      <div class="endpoint-body">
        <p>Provides the public key set (RFC 7517) used to validate the JWS signatures issued by the national Registrar.</p>
        <strong>cURL example:</strong>
        <pre>curl -i "%s/.well-known/jwks.json"</pre>
      </div>
    </div>

    <footer>
      EUDI Registrar API: documentation of this instance.
    </footer>
  </div>
</body>
</html>`, h.publicURL, h.publicURL, h.publicURL, h.publicURL, h.publicURL, h.publicURL, h.publicURL)

	html = strings.Replace(html, "    <footer>", h.testAPIDocsSection()+"    <footer>", 1)
	html = strings.Replace(html, "  <div class=\"container\">\n", "  <div class=\"container\">\n"+englishOnlyNotice(), 1)

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(html))
}

// englishOnlyNotice tells, in each language of the portal and in an element that carries its own
// language, that this page is written in English only. The page itself is English (lang="en").
func englishOnlyNotice() string {
	var b strings.Builder
	b.WriteString("    <div style=\"color: var(--text-muted); font-size: 0.85rem; margin-bottom: 1rem;\">\n")
	for _, lang := range i18n.Codes() {
		b.WriteString("      <p lang=\"" + lang + "\">" + stdhtml.EscapeString(i18n.T(lang, "server.api_docs.english_only")) + "</p>\n")
	}
	b.WriteString("    </div>\n")
	return b.String()
}
