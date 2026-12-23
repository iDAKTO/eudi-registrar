// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package notify

// E-mail templates: the texts come from the translation catalogue (pkg/i18n,
// "notify" namespace), in the deployment's notification language
// (REGISTRAR_NOTIFICATION_LANG, English by default).

import (
	"errors"
	"fmt"
	"html"
	"net/url"
	"strings"
	"time"
	"unicode"

	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/i18n"
	"eudi-registrar/pkg/model"
)

// esc escapes a value for an HTML body or attribute.
func esc(v string) string { return html.EscapeString(v) }

const defaultOrgName = config.DefaultNoticeOrgName

// oneLine returns a declared value as a single line: every control character and every line or
// paragraph separator becomes a space, so that the text that follows a break in the value never
// reads as the next lines of a message (a status, a link). The registrar refuses such values when
// they are declared; the notices do not rely on it.
func oneLine(v string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return ' '
		}
		return r
	}, v)
}

// demoSubjectTag is put in front of every subject while the notices carry the
// demonstrator wording (see brand).
const demoSubjectTag = "[DEMO]"

// brand is the wording of the notices of a deployment: the language, the name of
// the sending organisation and whether the notices carry the demonstrator
// wording (the [DEMO] subject tag, the "unofficial service" banner and the
// demonstrator footer). A production deployment turns it off.
type brand struct {
	lang       string
	orgName    string
	production bool
}

// subject puts the demonstrator tag in front of a subject, unless production.
func (b brand) subject(subject string) string {
	if b.production {
		return subject
	}
	return demoSubjectTag + " " + subject
}

// bannerText is the banner line of a text body (ending with a line break), empty in production.
func (b brand) bannerText() string {
	if b.production {
		return ""
	}
	return i18n.T(b.lang, "notify.demo_tag") + "\n"
}

// badgeHTML is the banner of an HTML body, empty in production.
func (b brand) badgeHTML() string {
	if b.production {
		return ""
	}
	return `<div class="demo-badge">` + esc(i18n.T(b.lang, "notify.demo_tag")) + `</div>`
}

// footerHTML is the footer line of an HTML body.
func (b brand) footerHTML(orgName string) string {
	if b.production {
		return esc(orgName)
	}
	return string(i18n.HTML(b.lang, "notify.footer_demo", orgName))
}

// statusText returns the label of a status followed by its code ("Under review (UNDER_REVIEW)"),
// or the bare code if it is not in the catalogue.
func statusText(lang, code string) string {
	if code == "" || !i18n.Has("common.status."+code) {
		return code
	}
	return i18n.T(lang, "notify.status_label", i18n.T(lang, "common.status."+code), code)
}

// wrpStatusText does the same for the registration status of a relying party.
func wrpStatusText(lang, code string) string {
	if code == "" || !i18n.Has("common.wrp_status."+code) {
		return statusText(lang, code)
	}
	return i18n.T(lang, "notify.status_label", i18n.T(lang, "common.wrp_status."+code), code)
}

// buildWRPStatusEmail formats mandatory legal email to the WRP under Article 9(5).
// It includes: decision, date, origin, grounds/reasons, legal appeals, revoked certificates.
// It excludes: internal proportionality assessment.
func buildWRPStatusEmail(b brand, from string, wrp *model.WRP, prevStatus, newStatus model.WRPStatus, origin, reason, appeals string, revokedCerts []string, recipients []string) EmailMessage {
	lang, orgName := b.lang, b.orgName
	if orgName == "" {
		orgName = defaultOrgName
	}
	T := func(key string, args ...any) string { return i18n.T(lang, key, args...) }
	// H builds HTML: the catalogue text is trusted, its arguments are escaped.
	H := func(key string, args ...any) string { return string(i18n.HTML(lang, key, args...)) }

	statusTitle := ""
	switch newStatus {
	case model.WRPStatusSuspended:
		statusTitle = T("notify.wrp.title_suspended")
	case model.WRPStatusCancelled:
		statusTitle = T("notify.wrp.title_cancelled")
	case model.WRPStatusRegistered:
		statusTitle = T("notify.wrp.title_reactivated")
	default:
		statusTitle = string(newStatus)
	}

	wrpName := wrp.LegalName
	if wrpName == "" {
		wrpName = wrp.TradeName
	}
	if wrpName == "" {
		wrpName = wrp.Identifier
	}
	wrpName = oneLine(wrpName)

	subject := b.subject(T("notify.wrp.subject", statusTitle, wrp.Identifier))
	nowStr := time.Now().Format("2006-01-02 15:04:05 MST")

	revokedStr := T("notify.wrp.no_cert")
	if len(revokedCerts) > 0 {
		revokedStr = strings.Join(revokedCerts, "\n- ")
		revokedStr = "- " + revokedStr
	}
	prev, next := wrpStatusText(lang, string(prevStatus)), wrpStatusText(lang, string(newStatus))

	textBody := T("notify.wrp.text_body", orgName, b.bannerText(), strings.Join(recipients, ", "), nowStr, origin, wrpName, wrp.Identifier, statusTitle, prev, next, reason, revokedStr, appeals)

	var certsHTML strings.Builder
	if len(revokedCerts) > 0 {
		certsHTML.WriteString("<ul>")
		for _, c := range revokedCerts {
			certsHTML.WriteString(fmt.Sprintf("<li><code>%s</code></li>", esc(c)))
		}
		certsHTML.WriteString("</ul>")
	} else {
		certsHTML.WriteString("<p><em>" + H("notify.wrp.html_no_cert") + "</em></p>")
	}

	htmlBody := fmt.Sprintf(`<!DOCTYPE html>
<html lang="%s">
<head>
  <meta charset="utf-8">
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; line-height: 1.5; color: #1e293b; background: #f8fafc; padding: 20px; }
    .container { max-width: 640px; margin: 0 auto; background: #ffffff; border-radius: 8px; overflow: hidden; border: 1px solid #cbd5e1; box-shadow: 0 2px 8px rgba(0,0,0,0.04); }
    .header { background: #334155; color: white; padding: 20px 24px; }
    .demo-badge { display: inline-block; background: #f59e0b; color: #78350f; font-size: 11px; font-weight: 700; text-transform: uppercase; padding: 2px 8px; border-radius: 4px; margin-bottom: 8px; }
    .header h1 { margin: 0; font-size: 18px; font-weight: 700; color: #ffffff; }
    .content { padding: 24px; }
    .alert-box { background: #fef2f2; border-left: 4px solid #ef4444; padding: 12px 16px; border-radius: 4px; margin-bottom: 20px; font-size: 14px; color: #991b1b; }
    .meta-table { width: 100%%; border-collapse: collapse; margin-bottom: 20px; font-size: 14px; }
    .meta-table td { padding: 6px 10px; border-bottom: 1px solid #f1f5f9; }
    .meta-table td.label { font-weight: 600; color: #64748b; width: 35%%; }
    .section-title { font-size: 14px; font-weight: 700; color: #0f172a; margin: 18px 0 6px 0; border-bottom: 1px solid #e2e8f0; padding-bottom: 4px; }
    .remedies-box { background: #f8fafc; border: 1px solid #cbd5e1; border-radius: 6px; padding: 12px; font-size: 13px; color: #334155; line-height: 1.5; }
    .footer { background: #f8fafc; padding: 14px 24px; font-size: 12px; color: #64748b; border-top: 1px solid #e2e8f0; text-align: center; }
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      %s
      <h1>%s</h1>
    </div>
    <div class="content">
      <div class="alert-box">
        <strong>%s</strong><br>
        %s
      </div>

      <table class="meta-table">
        <tr>
          <td class="label">%s</td>
          <td><strong>%s</strong></td>
        </tr>
        <tr>
          <td class="label">%s</td>
          <td><code>%s</code></td>
        </tr>
        <tr>
          <td class="label">%s</td>
          <td>%s</td>
        </tr>
        <tr>
          <td class="label">%s</td>
          <td><code>%s</code> &rarr; <strong style="color: #b91c1c;">%s</strong></td>
        </tr>
      </table>

      <div class="section-title">%s</div>
      <p style="font-size: 14px; color: #334155; white-space: pre-wrap;">%s</p>

      <div class="section-title">%s</div>
      <div style="font-size: 13px; color: #334155;">
        %s
      </div>

      <div class="section-title">%s</div>
      <div class="remedies-box">
        %s
      </div>
    </div>
    <div class="footer">
      %s<br>
      %s
    </div>
  </div>
</body>
</html>`, esc(lang), b.badgeHTML(), esc(orgName),
		H("notify.wrp.html_decision", statusTitle), H("notify.wrp.html_date", nowStr),
		H("notify.wrp.html_wrp"), esc(wrpName),
		H("notify.wrp.html_identifier"), esc(wrp.Identifier),
		H("notify.wrp.html_origin"), esc(origin),
		H("notify.wrp.html_status_change"), esc(prev), esc(next),
		H("notify.wrp.html_grounds"), esc(reason),
		H("notify.wrp.html_certs"), certsHTML.String(),
		H("notify.wrp.html_redress"), esc(appeals),
		H("notify.wrp.html_footer"), H("notify.sender", orgName))

	return EmailMessage{
		To:          recipients,
		From:        from,
		Subject:     subject,
		TextBody:    textBody,
		HTMLBody:    htmlBody,
		Date:        time.Now(),
		Category:    "legal_art9_5_wrp",
		IsMandatory: true,
	}
}

// buildProviderRevocationEmail formats mandatory legal notification to WRPAC & WRPRC providers under Article 9(5).
// It includes: WRP identifier, decision, date, serial numbers and WRPRC identifiers to revoke.
// It excludes: detailed grounds and proportionality assessment.
func buildProviderRevocationEmail(b brand, from string, wrpIdentifier string, decision string, decisionDate time.Time, wrpacSerials []string, wrprcIDs []string, recipients []string) EmailMessage {
	lang, orgName := b.lang, b.orgName
	if orgName == "" {
		orgName = defaultOrgName
	}
	T := func(key string, args ...any) string { return i18n.T(lang, key, args...) }
	// H builds HTML: the catalogue text is trusted, its arguments are escaped.
	H := func(key string, args ...any) string { return string(i18n.HTML(lang, key, args...)) }

	subject := b.subject(T("notify.prov.subject", wrpIdentifier))
	dateStr := decisionDate.Format("2006-01-02 15:04:05 MST")
	decisionText := wrpStatusText(lang, decision)

	var wrpacText strings.Builder
	if len(wrpacSerials) > 0 {
		for _, s := range wrpacSerials {
			wrpacText.WriteString(T("notify.prov.serial_line", s) + "\n")
		}
	} else {
		wrpacText.WriteString(T("notify.prov.no_wrpac_line") + "\n")
	}

	var wrprcText strings.Builder
	if len(wrprcIDs) > 0 {
		for _, id := range wrprcIDs {
			wrprcText.WriteString(T("notify.prov.wrprc_line", id) + "\n")
		}
	} else {
		wrprcText.WriteString(T("notify.prov.no_wrprc_line") + "\n")
	}

	textBody := T("notify.prov.text_body", orgName, b.bannerText(), wrpIdentifier, decisionText, dateStr, wrpacText.String(), wrprcText.String())

	var wrpacHTML strings.Builder
	if len(wrpacSerials) > 0 {
		wrpacHTML.WriteString("<ul>")
		for _, s := range wrpacSerials {
			wrpacHTML.WriteString("<li>" + string(i18n.HTML(lang, "notify.prov.html_serial", s)) + "</li>")
		}
		wrpacHTML.WriteString("</ul>")
	} else {
		wrpacHTML.WriteString("<p><em>" + H("notify.prov.html_no_wrpac") + "</em></p>")
	}

	var wrprcHTML strings.Builder
	if len(wrprcIDs) > 0 {
		wrprcHTML.WriteString("<ul>")
		for _, id := range wrprcIDs {
			wrprcHTML.WriteString("<li>" + string(i18n.HTML(lang, "notify.prov.html_wrprc_id", id)) + "</li>")
		}
		wrprcHTML.WriteString("</ul>")
	} else {
		wrprcHTML.WriteString("<p><em>" + H("notify.prov.html_no_wrprc") + "</em></p>")
	}

	htmlBody := fmt.Sprintf(`<!DOCTYPE html>
<html lang="%s">
<head>
  <meta charset="utf-8">
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; color: #1e293b; background: #f8fafc; padding: 20px; }
    .container { max-width: 600px; margin: 0 auto; background: #ffffff; border-radius: 8px; border: 1px solid #cbd5e1; overflow: hidden; }
    .header { background: #475569; color: white; padding: 18px 20px; }
    .demo-badge { display: inline-block; background: #f59e0b; color: #78350f; font-size: 11px; font-weight: 700; text-transform: uppercase; padding: 2px 8px; border-radius: 4px; margin-bottom: 6px; }
    .header h2 { margin: 0; font-size: 16px; color: #ffffff; }
    .content { padding: 20px; font-size: 14px; line-height: 1.5; }
    .meta-box { background: #f1f5f9; padding: 12px; border-radius: 6px; margin-bottom: 16px; font-size: 13px; }
    .section-title { font-weight: 700; color: #0f172a; margin-top: 16px; margin-bottom: 6px; border-bottom: 1px solid #e2e8f0; padding-bottom: 4px; font-size: 13px; text-transform: uppercase; letter-spacing: 0.05em; }
    .footer { background: #f8fafc; padding: 12px 20px; font-size: 11px; color: #64748b; border-top: 1px solid #e2e8f0; text-align: center; }
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      %s
      <h2>%s</h2>
    </div>
    <div class="content">
      <div class="meta-box">
        %s<br>
        %s<br>
        %s
      </div>

      <div class="section-title">%s</div>
      %s

      <div class="section-title">%s</div>
      %s
    </div>
    <div class="footer">
      %s
    </div>
  </div>
</body>
</html>`, esc(lang), b.badgeHTML(), H("notify.prov.html_title"),
		i18n.HTML(lang, "notify.prov.html_wrp_id", wrpIdentifier), i18n.HTML(lang, "notify.prov.html_decision", decisionText), i18n.HTML(lang, "notify.prov.html_date", dateStr),
		H("notify.prov.html_wrpac_title"), wrpacHTML.String(),
		H("notify.prov.html_wrprc_title"), wrprcHTML.String(),
		b.footerHTML(orgName))

	return EmailMessage{
		To:          recipients,
		From:        from,
		Subject:     subject,
		TextBody:    textBody,
		HTMLBody:    htmlBody,
		Date:        time.Now(),
		Category:    "legal_art9_5_providers",
		IsMandatory: true,
	}
}

// buildRequestStatusEmail formats comfort email for registration request workflow.
func buildRequestStatusEmail(b brand, from string, req *model.RegistrationRequest, prevStatus, newStatus model.RequestStatus, comment, recipient string, baseURL ...string) (EmailMessage, error) {
	lang, orgName := b.lang, b.orgName
	if orgName == "" {
		orgName = defaultOrgName
	}

	if len(baseURL) == 0 || strings.TrimSpace(baseURL[0]) == "" {
		return EmailMessage{}, errors.New("publicBaseUrl is required to generate the request status e-mail (value missing)")
	}
	publicBase := strings.TrimRight(strings.TrimSpace(baseURL[0]), "/")
	T := func(key string, args ...any) string { return i18n.T(lang, key, args...) }
	// H builds HTML: the catalogue text is trusted, its arguments are escaped.
	H := func(key string, args ...any) string { return string(i18n.HTML(lang, key, args...)) }

	statusDesc := ""
	switch newStatus {
	case model.ReqStatusAccepted, model.ReqStatusApplied:
		statusDesc = T("notify.req.accepted")
	case model.ReqStatusRefused:
		statusDesc = T("notify.req.refused")
	case model.ReqStatusNeedsSupplement:
		statusDesc = T("notify.req.supplement")
	case model.ReqStatusUnderReview:
		statusDesc = T("notify.req.review")
	default:
		statusDesc = string(newStatus)
	}

	wrpName := req.Proposed.LegalName
	if wrpName == "" {
		wrpName = req.WRPIdentifier
	}
	wrpName = oneLine(wrpName)

	subject := b.subject(T("notify.req.subject", statusDesc, req.RequestID))
	link := fmt.Sprintf("%s/declarant/requests/%s", publicBase, url.PathEscape(req.RequestID))

	textBody := T("notify.req.text_body", orgName, b.bannerText(), req.RequestID, wrpName, statusDesc, comment, link)

	htmlBody := fmt.Sprintf(`<!DOCTYPE html>
<html lang="%s">
<head>
  <meta charset="utf-8">
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; color: #1e293b; background: #f8fafc; padding: 20px; }
    .container { max-width: 600px; margin: 0 auto; background: #ffffff; border-radius: 8px; border: 1px solid #cbd5e1; overflow: hidden; }
    .header { background: #334155; color: white; padding: 18px 20px; }
    .demo-badge { display: inline-block; background: #f59e0b; color: #78350f; font-size: 11px; font-weight: 700; text-transform: uppercase; padding: 2px 8px; border-radius: 4px; margin-bottom: 6px; }
    .header h2 { margin: 0; font-size: 16px; color: #ffffff; }
    .body { padding: 20px; font-size: 14px; line-height: 1.6; }
    .btn { display: inline-block; background: #2563eb; color: white; padding: 10px 18px; border-radius: 6px; text-decoration: none; font-weight: 600; margin-top: 15px; }
    .comment-box { background: #f1f5f9; border-left: 4px solid #3b82f6; padding: 12px; margin: 15px 0; font-style: italic; }
    .footer { background: #f8fafc; padding: 12px 20px; font-size: 11px; color: #64748b; border-top: 1px solid #e2e8f0; text-align: center; }
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      %s
      <h2>%s</h2>
    </div>
    <div class="body">
      <p>%s</p>
      <p>%s</p>
      <p style="font-size: 15px; font-weight: bold; color: #2563eb;">%s</p>
      <div class="comment-box">%s</div>
      <p>%s</p>
      <a href="%s" class="btn">%s</a>
    </div>
    <div class="footer">
      %s
    </div>
  </div>
</body>
</html>`, esc(lang), b.badgeHTML(), esc(orgName),
		H("notify.req.html_hello"), i18n.HTML(lang, "notify.req.html_changed", req.RequestID, wrpName),
		esc(statusDesc), esc(comment), H("notify.req.html_follow"), esc(link), H("notify.req.html_button"),
		b.footerHTML(orgName))

	return EmailMessage{
		To:          []string{recipient},
		From:        from,
		Subject:     subject,
		TextBody:    textBody,
		HTMLBody:    htmlBody,
		Date:        time.Now(),
		Category:    CategoryRequestStatus,
		IsMandatory: false,
	}, nil
}

// buildCertificatesReadyEmail formats comfort email when certificates and keys are issued.
func buildCertificatesReadyEmail(b brand, from string, wrp *model.WRP, recipient string, baseURL ...string) (EmailMessage, error) {
	lang, orgName := b.lang, b.orgName
	if orgName == "" {
		orgName = defaultOrgName
	}

	if len(baseURL) == 0 || strings.TrimSpace(baseURL[0]) == "" {
		return EmailMessage{}, errors.New("publicBaseUrl is required to generate the certificates-available e-mail (value missing)")
	}
	publicBase := strings.TrimRight(strings.TrimSpace(baseURL[0]), "/")
	T := func(key string, args ...any) string { return i18n.T(lang, key, args...) }
	// H builds HTML: the catalogue text is trusted, its arguments are escaped.
	H := func(key string, args ...any) string { return string(i18n.HTML(lang, key, args...)) }

	wrpName := wrp.LegalName
	if wrpName == "" {
		wrpName = wrp.Identifier
	}
	wrpName = oneLine(wrpName)

	subject := b.subject(T("notify.certs.subject", wrp.Identifier))
	link := fmt.Sprintf("%s/declarant/certificates?wrp=%s", publicBase, url.QueryEscape(wrp.Identifier))
	textBody := T("notify.certs.text_body", orgName, b.bannerText(), link)

	htmlBody := fmt.Sprintf(`<!DOCTYPE html>
<html lang="%s">
<head>
  <meta charset="utf-8">
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; color: #1e293b; background: #f8fafc; padding: 20px; }
    .container { max-width: 600px; margin: 0 auto; background: #ffffff; border-radius: 8px; border: 1px solid #cbd5e1; overflow: hidden; }
    .header { background: #334155; color: white; padding: 18px 20px; }
    .demo-badge { display: inline-block; background: #f59e0b; color: #78350f; font-size: 11px; font-weight: 700; text-transform: uppercase; padding: 2px 8px; border-radius: 4px; margin-bottom: 6px; }
    .header h2 { margin: 0; font-size: 16px; color: #ffffff; }
    .body { padding: 20px; font-size: 14px; line-height: 1.6; }
    .alert { background: #fef3c7; border-left: 4px solid #f59e0b; padding: 12px; margin: 15px 0; font-size: 13px; color: #92400e; }
    .btn { display: inline-block; background: #2563eb; color: white; padding: 10px 18px; border-radius: 6px; text-decoration: none; font-weight: 600; margin-top: 10px; }
    .footer { background: #f8fafc; padding: 12px 20px; font-size: 11px; color: #64748b; border-top: 1px solid #e2e8f0; text-align: center; }
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      %s
      <h2>%s</h2>
    </div>
    <div class="body">
      <p>%s</p>
      <div class="alert">
        %s
      </div>
      <a href="%s" class="btn">%s</a>
    </div>
    <div class="footer">
      %s
    </div>
  </div>
</body>
</html>`, esc(lang), b.badgeHTML(), H("notify.certs.html_title"),
		i18n.HTML(lang, "notify.certs.html_ready", wrpName), i18n.HTML(lang, "notify.certs.html_key_alert"),
		esc(link), H("notify.certs.html_button"), b.footerHTML(orgName))

	return EmailMessage{
		To:          []string{recipient},
		From:        from,
		Subject:     subject,
		TextBody:    textBody,
		HTMLBody:    htmlBody,
		Date:        time.Now(),
		Category:    CategoryCertificatesReady,
		IsMandatory: false,
	}, nil
}

// buildKeyDownloadedEmail formats security confirmation email upon key download.
func buildKeyDownloadedEmail(b brand, from string, wrp *model.WRP, format, recipient string) EmailMessage {
	lang, orgName := b.lang, b.orgName
	if orgName == "" {
		orgName = defaultOrgName
	}
	T := func(key string, args ...any) string { return i18n.T(lang, key, args...) }
	// H builds HTML: the catalogue text is trusted, its arguments are escaped.
	H := func(key string, args ...any) string { return string(i18n.HTML(lang, key, args...)) }

	wrpName := wrp.LegalName
	if wrpName == "" {
		wrpName = wrp.Identifier
	}
	wrpName = oneLine(wrpName)

	subject := b.subject(T("notify.key.subject", wrp.Identifier))
	nowStr := time.Now().Format("2006-01-02 15:04:05 MST")

	textBody := T("notify.key.text_body", orgName, b.bannerText(), wrpName, wrp.Identifier, format, nowStr)

	htmlBody := fmt.Sprintf(`<!DOCTYPE html>
<html lang="%s">
<head>
  <meta charset="utf-8">
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; color: #1e293b; background: #f8fafc; padding: 20px; }
    .container { max-width: 600px; margin: 0 auto; background: #ffffff; border-radius: 8px; border: 1px solid #cbd5e1; overflow: hidden; }
    .header { background: #334155; color: white; padding: 18px 20px; }
    .demo-badge { display: inline-block; background: #f59e0b; color: #78350f; font-size: 11px; font-weight: 700; text-transform: uppercase; padding: 2px 8px; border-radius: 4px; margin-bottom: 6px; }
    .header h2 { margin: 0; font-size: 16px; color: #ffffff; }
    .body { padding: 20px; font-size: 14px; line-height: 1.6; }
    .footer { background: #f8fafc; padding: 12px 20px; font-size: 11px; color: #64748b; border-top: 1px solid #e2e8f0; text-align: center; }
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      %s
      <h2>%s</h2>
    </div>
    <div class="body">
      <p>%s</p>
      <p style="color: #64748b; font-size: 13px;">%s</p>
    </div>
    <div class="footer">
      %s
    </div>
  </div>
</body>
</html>`, esc(lang), b.badgeHTML(), H("notify.key.html_title"),
		i18n.HTML(lang, "notify.key.html_downloaded", wrpName, format, nowStr), H("notify.key.html_purged"),
		b.footerHTML(orgName))

	return EmailMessage{
		To:          []string{recipient},
		From:        from,
		Subject:     subject,
		TextBody:    textBody,
		HTMLBody:    htmlBody,
		Date:        time.Now(),
		Category:    CategoryKeyDownloaded,
		IsMandatory: false,
	}
}
