// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

// Screenshots of the main registrar pages in English, French and Greek. Run by the Go test
// TestI18n_Captures (pkg/ui/i18n_captures_test.go), which starts a test registrar (throwaway demo data)
// and writes the parameters to a JSON file:
//   node scripts/i18n-captures.mjs <parameters.json>
// Parameters: base (URL of the registrar), tokens (session
// cookies per account), chrome (browser executable), tools (folder where playwright-core is installed),
// output (output folder), request (identifier of a demo request).
// Output: <output>/captures/<language>-<space>-<page>.png and <output>/captures.json (pages, HTTP statuses, lang
// attribute, loaded fonts, overflowing texts).
import { createRequire } from "node:module";
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { join } from "node:path";

const P = JSON.parse(readFileSync(process.argv[2], "utf8"));
const require = createRequire(join(P.tools, "package.json"));
const { chromium } = require("playwright-core");

const DIR = join(P.output, "captures");
mkdirSync(DIR, { recursive: true });

const pages = [
  ["public", "home", "/", null],
  ["public", "directory", "/services", null],
  ["public", "service", "/services/FR-SIREN-000000018/srv-acme-onboarding", null],
  ["public", "wrp", "/wrp/FR-SIREN-000000018", null],
  ["public", "trust", "/trust", null],
  ["public", "registration-policy", "/registration-policy", null],
  ["public", "general-access", "/policies/general-access", null],
  ["public", "login", "/login", null],
  ["public", "legal-notice", "/legal-notice", null],
  ["public", "accessibility", "/accessibility", null],
  ["public", "personal-data", "/personal-data", null],
  ["public", "cookies", "/cookies", null],
  ["declarant", "dashboard", "/declarant", "alice"],
  ["declarant", "new-request", "/declarant/new-request", "alice"],
  // Steps 2 (representative and power of attorney) and 4 (entitlements) of the form,
  // shown without input through the page's own function.
  ["declarant", "new-request-step2", "/declarant/new-request", "alice", "activatePane(2)"],
  ["declarant", "new-request-step4", "/declarant/new-request", "alice", "activatePane(4)"],
  ["declarant", "certificates", "/declarant/certificates", "alice"],
  ["declarant", "domains", "/declarant/domains?wrp=FR-SIREN-000000018&service=srv-acme-onboarding", "alice"],
  ["operator", "queue", "/operator", "claire"],
  ["operator", "surveillance", "/operator/surveillance", "claire"],
  ["operator", "wrp", "/operator/wrp/FR-SIREN-000000018", "claire"],
  ["admin", "accounts", "/admin/accounts", "admin"],
  ["admin", "audit", "/admin/audit", "admin"],
  ["admin", "oidc", "/admin/oidc", "admin"],
  ["admin", "debug", "/admin/debug", "admin"],
];
if (P.request) {
  pages.push(["declarant", "request", `/declarant/requests/${P.request}`, "alice"]);
  pages.push(["operator", "review", `/operator/requests/${P.request}`, "claire"]);
  pages.push(["operator", "mandate", `/operator/requests/${P.request}/mandate`, "claire"]);
}

const R = { startedAt: new Date().toISOString(), pages: [] };
const browser = await chromium.launch({ executablePath: P.chrome, headless: true });

async function newContext(base, account, lang) {
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, locale: lang === "el" ? "el-GR" : lang });
  const url = new URL(base);
  const cookies = [{ name: "lang", value: lang, domain: url.hostname, path: "/" }];
  if (account) cookies.push({ name: "session_token", value: P.tokens[account], domain: url.hostname, path: "/" });
  await ctx.addCookies(cookies);
  return ctx;
}

// Loaded fonts and elements whose text overflows their box (length check).
async function measure(page) {
  return page.evaluate(async () => {
    await document.fonts.ready;
    const loadedFonts = [...document.fonts].filter((f) => f.status === "loaded").map((f) => `${f.family.replace(/"/g, "")} ${f.weight}`);
    const overflows = [];
    for (const el of document.querySelectorAll("a, button, .idk-badge, .badge, th, label, .idk-sidebar__link, .lang-switch__item")) {
      const st = getComputedStyle(el);
      if (st.display === "none" || st.visibility === "hidden" || el.offsetParent === null) continue;
      if (el.scrollWidth > el.clientWidth + 2 && st.overflow !== "visible") overflows.push(el.textContent.trim().slice(0, 80));
    }
    return { lang: document.documentElement.lang, title: document.title, loadedFonts: [...new Set(loadedFonts)].sort(), overflows };
  });
}

async function capture(base, theme, area, name, route, account, lang, clickSelector, script) {
  const ctx = await newContext(base, account, lang);
  const page = await ctx.newPage();
  const sep = route.includes("?") ? "&" : "?";
  const resp = await page.goto(`${base}${route}${sep}lang=${lang}`, { waitUntil: "networkidle" });
  if (clickSelector) {
    try {
      await page.waitForSelector(clickSelector, { state: "visible", timeout: 5000 });
      await page.click(clickSelector);
      await page.waitForTimeout(1500);
    } catch (e) {
      /* panel missing: reflected in the status */
    }
  }
  if (script) await page.evaluate(script);
  await page.waitForTimeout(300);
  const m = await measure(page);
  const file = `${lang}-${area}-${name}.png`;
  await page.screenshot({ path: join(DIR, file), fullPage: !clickSelector });
  R.pages.push({ theme, lang, area, name, route, status: resp ? resp.status() : 0, file, ...m });
  console.log(`${resp ? resp.status() : "?"} ${file} lang=${m.lang} loadedFonts=${m.loadedFonts.join(", ")}`);
  await ctx.close();
}

for (const lang of ["en", "fr", "el"]) {
  for (const [area, name, route, account, script] of pages) await capture(P.base, "idakto", area, name, route, account, lang, null, script);
}
await browser.close();
R.finishedAt = new Date().toISOString();
writeFileSync(join(P.output, "captures.json"), JSON.stringify(R, null, 2));
const failed = R.pages.filter((p) => p.status !== 200);
console.log(`${R.pages.length} captures, ${failed.length} HTTP status(es) other than 200`);
process.exit(failed.length ? 1 : 0);
