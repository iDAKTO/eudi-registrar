// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package notify

import (
	"errors"
	"fmt"
	"strings"

	"eudi-registrar/pkg/config"
)

// implicitTLSPort is the port of SMTP over implicit TLS (SMTPS). The notifier speaks
// SMTP and upgrades the connection with STARTTLS; it does not support implicit TLS.
const implicitTLSPort = 465

// ValidateConfig checks the mail settings that the registrar must refuse at
// start-up rather than discover when a notice is sent. It checks nothing when the
// mail gateway is disabled (nothing is sent). It refuses:
//   - a user name without a password (the authentication would be skipped silently),
//     and a password without a user name;
//   - port 465: the notifier supports STARTTLS (ports 587 and 25), not implicit TLS,
//     and a connection to an implicit-TLS port would only time out;
//   - in production, a mail gateway enabled without a host (the mail would go to
//     localhost:1025, where nothing listens).
func ValidateConfig(cfg config.SMTPConfig, production bool) error {
	if !cfg.Enabled {
		return nil
	}
	var problems []error
	if cfg.User != "" && cfg.Pass == "" {
		problems = append(problems, errors.New("REGISTRAR_SMTP_USER is set without REGISTRAR_SMTP_PASS: the authentication would be skipped; set both or neither"))
	}
	if cfg.User == "" && cfg.Pass != "" {
		problems = append(problems, errors.New("REGISTRAR_SMTP_PASS is set without REGISTRAR_SMTP_USER: set both or neither"))
	}
	if cfg.Port == implicitTLSPort {
		problems = append(problems, fmt.Errorf("REGISTRAR_SMTP_PORT=%d (implicit TLS) is not supported: the registrar connects in clear and upgrades with STARTTLS; use port 587 (or 25) of the mail relay", implicitTLSPort))
	}
	if production && strings.TrimSpace(cfg.Host) == "" {
		problems = append(problems, errors.New("the mail gateway is enabled but REGISTRAR_SMTP_HOST is not set: set the host of the mail relay (without it the mail would go to localhost:1025)"))
	}
	if len(problems) == 0 {
		return nil
	}
	return fmt.Errorf("mail configuration error: %w", errors.Join(problems...))
}
