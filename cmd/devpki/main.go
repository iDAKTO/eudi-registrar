// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

// Command devpki generates a throwaway PKI for local development.
//
//	go run ./cmd/devpki [-out dev/pki]
//
// The keys are created on the spot and are not protected: never use this PKI
// for a real deployment.
package main

import (
	"flag"
	"fmt"
	"os"

	"eudi-registrar/pkg/devpki"
)

func main() {
	out := flag.String("out", "dev/pki", "output directory (certs/, keys/, crl/)")
	force := flag.Bool("force", false, "overwrite an existing PKI")
	flag.Parse()

	if _, err := os.Stat(*out); err == nil && !*force {
		fmt.Fprintf(os.Stderr, "devpki: %s already exists (use -force to regenerate it)\n", *out)
		os.Exit(1)
	}
	if err := devpki.Generate(*out); err != nil {
		fmt.Fprintf(os.Stderr, "devpki: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Development PKI written to %s (throwaway keys, not for production)\n", *out)
}
