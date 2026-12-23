// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"eudi-registrar/pkg/api"
	"eudi-registrar/pkg/auth"
	"eudi-registrar/pkg/catalogclient"
	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/db"
	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/migrate"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/notify"
	"eudi-registrar/pkg/oidc"
	"eudi-registrar/pkg/repository"
	"eudi-registrar/pkg/ui"
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "db":
			if len(os.Args) > 2 && os.Args[2] == "check" {
				dbCfg := db.LoadConfigFromEnv()
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				if _, err := db.RunCheck(ctx, dbCfg, os.Stdout); err != nil {
					log.Fatalf("DB check: %v", err)
				}
				return
			}
			log.Fatalf("Usage: registrar db check")

		case "admin":
			if len(os.Args) > 2 && os.Args[2] == "apikey" {
				runAPIKeyCommand(os.Args[3:])
				return
			}
			if len(os.Args) > 2 && os.Args[2] == "bootstrap" {
				opts, err := parseBootstrapArgs(os.Args[3:])
				if err != nil {
					log.Fatalf("%v\nUsage: registrar admin bootstrap --email <email> [--username <username>] [--name <displayName>] [--provider <provider>] [--promote-existing]", err)
				}
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				adminRepo, closeRepo, err := openAdminRepository(ctx)
				if err != nil {
					log.Fatalf("%v", err)
				}
				defer closeRepo()

				accountSvc := auth.NewAccountService(adminRepo)
				user, err := accountSvc.BootstrapAdminPromoting(ctx, opts.PromoteExisting, opts.Email, opts.Username, opts.DisplayName, opts.Provider)
				if err != nil {
					log.Fatalf("Bootstrap admin: %v", err)
				}
				fmt.Printf("[BOOTSTRAP-ADMIN] Administrator account configured: ID=%s Username=%s Email=%s Role=%s Status=%s Providers=%v\n",
					user.ID, user.Username, user.Email, user.Role, user.Status, user.AllowedProviders)
				return
			}
			log.Fatalf("Usage: registrar admin bootstrap --email <email> [--username <username>] [--name <displayName>] [--provider <provider>] [--promote-existing]\n       registrar admin apikey {create|list|revoke} ...")
		case "migrate":
			if len(os.Args) > 2 {
				dbCfg := db.LoadConfigFromEnv()
				dbCfg.AllowOwner = true // Migrations require owner account
				// A run that waits for another one holds the same limit as a long migration.
				ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
				defer cancel()

				sqlDB, err := db.OpenSQLDB(dbCfg)
				if err != nil {
					log.Fatalf("Connecting to PostgreSQL for migrations: %v", err)
				}
				defer sqlDB.Close()

				switch os.Args[2] {
				case "up":
					fmt.Println("[MIGRATE] Applying PostgreSQL migrations (a PostgreSQL advisory lock serialises concurrent runs: a second run waits for the first)...")
					if err := db.RunMigrations(ctx, sqlDB); err != nil {
						log.Fatalf("Applying migrations: %v", err)
					}
					newVer, _ := db.GetMigrationVersion(ctx, sqlDB)
					fmt.Printf("[OK] Migrations applied. Current schema version: %d (expected: %d)\n", newVer, db.ExpectedMigrationVersion)
					return
				case "status":
					fmt.Println("[MIGRATE-STATUS] PostgreSQL migration status:")
					if err := db.MigrateStatus(ctx, sqlDB); err != nil {
						log.Fatalf("Reading migration status: %v", err)
					}
					curVer, _ := db.GetMigrationVersion(ctx, sqlDB)
					fmt.Printf("\nCurrent version: %d (minimum version expected by the binary: %d)\n", curVer, db.ExpectedMigrationVersion)
					return
				case "down":
					fmt.Println("[MIGRATE-DOWN] Rolling back the last migration...")
					if err := db.MigrateDown(ctx, sqlDB, dbCfg.Host); err != nil {
						log.Fatalf("Rolling back migration: %v", err)
					}
					newVer, _ := db.GetMigrationVersion(ctx, sqlDB)
					fmt.Printf("[OK] Rollback done. Current schema version: %d\n", newVer)
					return
				}
			}
			log.Fatalf("Usage: registrar migrate {up|status|down}")

		case "migrate-from-files":
			dataDir := "./data"
			for i := 2; i < len(os.Args); i++ {
				if os.Args[i] == "--data" && i+1 < len(os.Args) {
					dataDir = os.Args[i+1]
					i++
				}
			}

			dbCfg := db.LoadConfigFromEnv()
			if !config.IsLoopbackHost(dbCfg.Host) {
				log.Fatalf("Refused: 'migrate-from-files' is only allowed locally (localhost/127.0.0.1). Current host: %s", dbCfg.Host)
			}

			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()

			pool, err := db.Connect(ctx, dbCfg)
			if err != nil {
				log.Fatalf("Connecting to PostgreSQL: %v", err)
			}
			defer pool.Close()

			pgRepo := repository.NewPostgresRepository(pool)
			if _, err := migrate.RunFileMigration(ctx, dataDir, pgRepo, os.Stdout); err != nil {
				log.Fatalf("Migration failed: %v", err)
			}
			return

		case "audit":
			if len(os.Args) > 2 && os.Args[2] == "verify" {
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()
				auditRepo, closeRepo, err := openAdminRepository(ctx)
				if err != nil {
					log.Fatalf("%v", err)
				}
				defer closeRepo()

				count, err := auditRepo.VerifyAuditChain(ctx)
				if errors.Is(err, repository.ErrAuditChainUnavailable) {
					fmt.Fprintln(os.Stderr, "[UNAVAILABLE] Audit chain not available with file storage: entries are not chained, so no verification is possible (PostgreSQL storage required).")
					os.Exit(3)
				}
				if err != nil {
					fmt.Fprintf(os.Stderr, "[SECURITY ALERT] Broken audit chain detected: %v\n", err)
					os.Exit(2)
				}
				fmt.Printf("[OK] Audit log intact: %d record(s) verified. No sign of tampering.\n", count)
				return
			}
			log.Fatalf("Usage: registrar audit verify")
		}
	}

	cfg, err := loadConfig()
	if err != nil {
		log.Fatalf("Refusing to start: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		log.Fatalf("Configuration error: %v", err)
	}

	var repo repository.Repository
	closeDatabase := func() {} // closes the PostgreSQL pool, if any
	dbCfg := db.LoadConfigFromEnv()
	// The configuration file can select the environment too: one rule for the whole process.
	dbCfg.Production = cfg.IsProduction()

	// 1. Production guard: DB configuration is mandatory in production (no silent fallback to file)
	if err := requireDatabaseInProduction(cfg, dbCfg); err != nil {
		log.Fatalf("Refusing to start: %v", err)
	}

	if dbCfg.Host != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		// 2. Schema version check: Application NEVER migrates at startup.
		// It strictly verifies that goose db version >= ExpectedMigrationVersion, otherwise refuses to start.
		sqlDB, err := db.OpenSQLDB(dbCfg)
		if err != nil {
			log.Fatalf("Checking the PostgreSQL database: %v", err)
		}
		if err := db.CheckMigrationVersion(ctx, sqlDB); err != nil {
			sqlDB.Close()
			log.Fatalf("Refusing to start: %v", err)
		}
		sqlDB.Close()

		pool, err := db.Connect(ctx, dbCfg)
		if err != nil {
			log.Fatalf("Connecting to PostgreSQL: %v", err)
		}
		repo = repository.NewPostgresRepository(pool)
		closeDatabase = pool.Close
		log.Printf("Using the PostgreSQL repository (%s:%d/%s)", dbCfg.Host, dbCfg.Port, dbCfg.Name)
	} else {
		log.Printf("[DEVELOPMENT WARNING] Starting in file mode (FileRepository: %s). This mode is strictly reserved for local development and tests. It is forbidden in production.", cfg.Paths.DataDir)
		if !cfg.IsProduction() {
			ensureSeedData(cfg.Paths.DataDir)
		}
		fRepo, err := repository.NewFileRepository(cfg.Paths.DataDir)
		if err != nil {
			log.Fatalf("Initializing repository: %v", err)
		}
		repo = fRepo
		log.Printf("Using the file repository (%s)", cfg.Paths.DataDir)
	}

	loader, err := crypto.NewCALoader(cfg)
	if err != nil {
		log.Fatalf("Initializing CA loader: %v", err)
	}

	signer, err := api.NewSigner(
		loader.RegisterSigner.Certificate,
		loader.RegisterSigner.PrivateKey,
		loader.RegisterSigner.Chain,
		cfg.Server.PublicURL,
	)
	if err != nil {
		log.Fatalf("Initializing API signer: %v", err)
	}
	signer.SetLifetimes(time.Duration(cfg.Server.ResponseLifetimeSeconds)*time.Second, time.Duration(cfg.Server.CheckResponseLifetimeSeconds)*time.Second)

	// Initialize PKI Issuance & Lifecycle Service
	issuanceSvc, err := issuance.NewService(repo, loader, cfg, cfg.Paths.DataDir)
	if err != nil {
		log.Fatalf("Initializing issuance service: %v", err)
	}

	// Start background periodic CRL renewal ticker (cancelled gracefully on shutdown)
	srvCtx, srvCancel := context.WithCancel(context.Background())
	defer srvCancel()
	issuanceSvc.StartCRLRefresher(srvCtx)
	// Private keys kept for delivery are deleted once they can no longer be delivered
	// (retention period elapsed, certificate revoked or expired).
	keyPurgerDone := issuanceSvc.StartKeyPurger(srvCtx)

	// Seed real certificates if dataset contains fictive/unissued certs
	// Only in an explicit local, dev or test environment: never in production.
	if !cfg.IsProduction() {
		if err := issuance.SeedRealCertificates(issuanceSvc, repo, loader, cfg); err != nil {
			log.Printf("Warning: seeding real certificates: %v", err)
		}
	}

	// Check if already-issued certificates match REGISTRAR_PUBLIC_URL
	issuance.CheckIssuedCertificatesPublicURL(repo, cfg.Server.PublicURL)

	repository.WarnNonASCIIAccounts(repo)

	authSvc := auth.NewService(repo, cfg.Security.KEKSecret)

	handler := api.NewAPIHandler(repo, signer, cfg.Server.PublicURL)
	handler.SetCALoader(loader)
	handler.SetPublicRateLimit(cfg.Server.PublicRateLimit)
	auth.SetTrustedProxyHops(cfg.Server.TrustedProxyHops)
	proxyRanges, err := auth.ParseProxyRanges(cfg.Server.TrustedProxyRanges)
	if err != nil {
		log.Fatalf("server.trustedProxyRanges: %v", err)
	}
	auth.SetTrustedProxyRanges(proxyRanges)
	log.Printf("Client address: %s", auth.DescribeTrustedProxies())
	handler.SetIssuanceService(issuanceSvc)

	uiHandler, err := ui.NewUIHandler(repo, cfg.Server.PublicURL, cfg.BrandMode)
	if err != nil {
		log.Fatalf("Initializing UI handler: %v", err)
	}
	uiHandler.SetAuthService(authSvc)
	uiHandler.SetCALoader(loader)
	uiHandler.SetIssuanceService(issuanceSvc)
	uiHandler.SetKEKSecret(cfg.Security.KEKSecret)
	outboxDir := ""
	if repo.BaseDir() != "" {
		outboxDir = filepath.Join(cfg.Paths.DataDir, "outbox")
	}
	var notifier *notify.SMTPNotifier
	// The callback records the date of a delivered legal notice in the history of the
	// organisation. It runs after the state of the notice was saved, and again in the
	// repair pass of the worker for a notice whose date is missing, so it leaves a
	// date that is already there as it is. The variable it reads is assigned before
	// the worker starts.
	onSuccess := func(ctx context.Context, item *notify.OutboxItem) error {
		if item.WRPIdentifier == "" {
			return nil
		}
		// The delivery date is a record the registrar keeps, not registered content: it raises the
		// stored version only, and a conflict with a concurrent write is resolved by reading the
		// record again.
		// The providers are notified when both of them accepted their notice.
		if item.Category == notify.CategoryLegalWRPACProvider || item.Category == notify.CategoryLegalWRPRCProvider {
			if all, err := notifier.ProvidersNotified(item); err != nil || !all {
				return err
			}
		}
		err := repository.UpdateWRP(repo, item.WRPIdentifier, func(wrp *model.WalletRelyingParty) bool {
			if item.HistoryIndex < 0 || item.HistoryIndex >= len(wrp.StatusHistory) {
				return false
			}
			entry := &wrp.StatusHistory[item.HistoryIndex]
			switch item.Category {
			case notify.CategoryLegalWRP:
				// The organisation is notified as soon as one of its contacts accepted the notice.
				if entry.NotifiedWRPAt != nil {
					return false
				}
				entry.NotifiedWRPAt = item.SentAt
			case notify.CategoryLegalWRPACProvider, notify.CategoryLegalWRPRCProvider:
				if entry.NotifiedProvidersAt != nil {
					return false
				}
				entry.NotifiedProvidersAt = item.SentAt
			default:
				return false
			}
			return true
		})
		if errors.Is(err, repository.ErrNotFound) {
			return nil
		}
		return err
	}
	// The queue of notices (retry, recorded status) is kept in the database with
	// PostgreSQL storage and in files with file storage.
	if outboxDir == "" {
		notifier = notify.NewSMTPNotifierWithRepository(cfg.SMTP, repo, onSuccess)
	} else {
		notifier = notify.NewSMTPNotifier(cfg.SMTP, outboxDir, onSuccess)
		notifier.SetAuditLog(repo)
		// The account invitations are saved through the repository: the worker takes
		// them over into the files of the outbox and sends them there.
		if q, ok := repo.(notify.QueueSource); ok {
			notifier.SetQueueSource(q)
		}
	}
	notifier.SetPublicBaseURL(cfg.Server.PublicURL)
	model.SetProductionNames(cfg.IsProduction())
	notifier.SetLanguage(cfg.Deployment.NotificationLang)
	uiHandler.SetNotifier(notifier)
	// The policy settings (response delay, appeal routes, bounds on applied changes) apply to the
	// portal and to the decisions taken through the API alike.
	uiHandler.SetPolicyConfig(cfg.Policy)
	handler.SetDecisionNotices(notifier, cfg.Policy.AppealText, cfg.Deployment.NotificationLang)

	if err := cfg.Validate(); err != nil {
		log.Fatalf("Configuration error: %v", err)
	}
	if err := notify.ValidateConfig(cfg.SMTP, cfg.IsProduction()); err != nil {
		log.Fatalf("Configuration error: %v", err)
	}
	// The worker starts last: the configuration is valid and the callback has its notifier.
	notifier.Start()

	catalogClient, err := catalogclient.NewClient(catalogclient.Config{
		BaseURL: cfg.Catalog.BaseURL,
	})
	if err != nil {
		log.Fatalf("Initializing catalog client: %v", err)
	}
	handler.SetCatalogValidator(catalogClient)
	uiHandler.SetCatalogValidator(catalogClient)
	uiHandler.SetCatalogClient(catalogClient)
	log.Printf("  • Attestations Catalog : %s", cfg.Catalog.BaseURL)

	oidcSvc := oidc.NewService(repo, cfg, nil)
	uiHandler.SetOIDCConfig(&cfg.OIDC, cfg.AuthMode)
	uiHandler.SetDebug(cfg.Debug.ToolsEnabled, cfg.Env)
	uiHandler.SetDeployment(cfg.Deployment)
	uiHandler.SetSessionDurations(cfg.Session.TTL, cfg.Session.IdleTimeout)
	uiHandler.SetRetention(cfg.Security.KeyRetentionDays, cfg.SMTP.OutboxRetentionDays, cfg.SMTP.OutboxUndeliveredRetentionDays)
	handler.EnableTestAPI(cfg.Debug.ToolsEnabled, cfg.Env, cfg.Security.KEKSecret)

	router := api.NewRouter(handler, authSvc, uiHandler, oidcSvc)

	addr := net.JoinHostPort(cfg.ListenHost(), strconv.Itoa(cfg.Server.Port))
	log.Printf("Starting EUDI Registrar on %s (Public URL: %s)", addr, cfg.Server.PublicURL)
	logStartupWarnings(cfg)
	log.Printf("  • TS5 Public API       : %s/wrp", cfg.Server.PublicURL)
	if uiHandler.DebugEnabled() {
		log.Printf("  • Debug Tools (Demo)   : %s/admin/debug", cfg.Server.PublicURL)
	}
	log.Printf("  • JWKS Keys            : %s/.well-known/jwks.json", cfg.Server.PublicURL)
	log.Printf("  • WRPAC CRL            : %s/crl/ca-wrpac.crl", cfg.Server.PublicURL)
	log.Printf("  • WRPRC Status List    : %s/status/wrprc.jwt", cfg.Server.PublicURL)
	log.Printf("WRPRC status_format: %s", cfg.WRPRC.StatusFormat)
	log.Printf("  • CA Certificate (AIA) : %s/certs/ca-wrpac.crt", cfg.Server.PublicURL)
	log.Printf("  • Health & Readiness   : %s/healthz , %s/readyz", cfg.Server.PublicURL, cfg.Server.PublicURL)
	log.Printf("  • Notifications SMTP   : %s:%d (Enabled: %v)", cfg.SMTP.Host, cfg.SMTP.Port, cfg.SMTP.Enabled)
	log.Printf("  • OpenAPI 3.1 Docs     : %s/api", cfg.Server.PublicURL)

	// Timeouts and header limit against slow or oversized connections. A 10 MB
	// mandate upload and the largest download (the audit export) fit well inside
	// the read and write deadlines.
	server := &http.Server{
		Addr:              addr,
		Handler:           router,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       2 * time.Minute,
		WriteTimeout:      2 * time.Minute,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
	}

	// Graceful shutdown: on SIGINT or SIGTERM the server stops accepting
	// connections and finishes the requests in progress (up to shutdownTimeout);
	// then the background jobs are stopped and the database is closed.
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatalf("Listening on %s: %v", addr, err)
	}
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)
	serverErr := runServer(server, ln, sigChan, shutdownTimeout)
	srvCancel()
	issuanceSvc.StopCRLRefresher()
	// The purge in progress finishes before the database is closed under it.
	if !waitFor(keyPurgerDone, keyPurgerStopTimeout) {
		log.Printf("[WARNING] The purge of stored private keys was still running after %s; closing the database anyway", keyPurgerStopTimeout)
	}
	notifier.Close()
	closeDatabase()
	if serverErr != nil {
		log.Fatalf("Server: %v", serverErr)
	}
	log.Println("Registrar stopped")
}

// runServer serves on ln until a signal arrives on stop, then shuts the server
// down gracefully: no new connection is accepted and the requests in progress
// get up to timeout to finish, after which they are cut. It returns the server
// error if the server failed, an error if the shutdown timed out, nil otherwise.
func runServer(server *http.Server, ln net.Listener, stop <-chan os.Signal, timeout time.Duration) error {
	serveErr := make(chan error, 1)
	go func() { serveErr <- server.Serve(ln) }()

	select {
	case err := <-serveErr:
		return err
	case sig := <-stop:
		log.Printf("Received %v: stopping the Registrar server and background workers...", sig)
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if err := server.Shutdown(ctx); err != nil {
		_ = server.Close()
		return fmt.Errorf("requests still in progress after %s were interrupted: %w", timeout, err)
	}
	return nil
}

// shutdownTimeout bounds the wait for the requests in progress at shutdown.
const shutdownTimeout = 30 * time.Second

// logStartupWarnings reports the settings that weaken a deployment.
func logStartupWarnings(cfg *config.Config) {
	if w := cfg.ListenWarning(); w != "" {
		log.Print(w)
	}
	for _, w := range cfg.StartupWarnings() {
		log.Print(w)
	}
	if cfg.TransportSecuredByPlatform {
		log.Printf("[WARNING] REGISTRAR_TRANSPORT_SECURED_BY_PLATFORM is on: plain http:// connections towards the signer, the identity providers and the catalogue are accepted because the platform is declared to encrypt and authenticate them (service mesh with mutual TLS). Nothing in the registrar checks it.")
	}
	if cfg.IsProduction() && !cfg.SMTP.Enabled {
		log.Printf("[WARNING] The SMTP gateway is disabled (REGISTRAR_SMTP_ALLOW_DISABLED is set): the mandatory notices (Article 9(5)) are queued but not sent, and the operator page reports them as undelivered.")
	}
}

func ensureSeedData(dataDir string) {
	wrpDir := filepath.Join(dataDir, "wrp")
	_ = os.MkdirAll(wrpDir, 0755)

	entries, err := os.ReadDir(wrpDir)
	hasWRP := false
	if err == nil {
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".json") {
				hasWRP = true
				break
			}
		}
	}

	if !hasWRP {
		seedSources := []string{filepath.Join(dataDir, "seed", "wrp"), "/app/seed/wrp", "./data/seed/wrp", "./seed/wrp"}
		for _, src := range seedSources {
			if sEntries, sErr := os.ReadDir(src); sErr == nil && len(sEntries) > 0 {
				log.Printf("Initializing data directory %s from seed source %s...", wrpDir, src)
				for _, se := range sEntries {
					if strings.HasSuffix(se.Name(), ".json") {
						content, err := os.ReadFile(filepath.Join(src, se.Name()))
						if err == nil {
							_ = os.WriteFile(filepath.Join(wrpDir, se.Name()), content, 0644)
						}
					}
				}
				break
			}
		}
	}

	// Seed users.json if missing
	targetUsers := filepath.Join(dataDir, "users.json")
	if _, err := os.Stat(targetUsers); os.IsNotExist(err) {
		userSources := []string{filepath.Join(dataDir, "seed", "users.json"), "/app/seed/users.json", "./data/seed/users.json"}
		for _, us := range userSources {
			if data, err := os.ReadFile(us); err == nil && len(data) > 0 {
				log.Printf("Initializing users from %s to %s...", us, targetUsers)
				_ = os.WriteFile(targetUsers, data, 0644)
				break
			}
		}
	}
}

// runAPIKeyCommand implements "registrar admin apikey create|list|revoke".
// The clear key is printed once on stdout at creation and never stored.
func runAPIKeyCommand(args []string) {
	usage := `Usage:
  registrar admin apikey create --account <email|username|id> [--name <label>] [--days <1-365>] [--by <claimed actor>]
  registrar admin apikey list [--account <email|username|id>]
  registrar admin apikey revoke <key-id> [--by <claimed actor>]`
	if len(args) == 0 {
		log.Fatal(usage)
	}
	flags := map[string]string{}
	var positional []string
	for i := 1; i < len(args); i++ {
		if strings.HasPrefix(args[i], "--") && i+1 < len(args) {
			flags[strings.TrimPrefix(args[i], "--")] = args[i+1]
			i++
		} else {
			positional = append(positional, args[i])
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	repo, closeRepo, err := openAdminRepository(ctx)
	if err != nil {
		log.Fatalf("%v", err)
	}
	defer closeRepo()

	switch args[0] {
	case "create":
		account := flags["account"]
		if account == "" {
			log.Fatal(usage)
		}
		days := 30
		if d := flags["days"]; d != "" {
			n, err := strconv.Atoi(d)
			if err != nil {
				log.Fatalf("--days: %v", err)
			}
			days = n
		}
		secret, key, err := auth.CreateAPIKey(repo, account, flags["name"], cliActor(flags["by"]), days)
		if err != nil {
			log.Fatalf("Creating API key: %v", err)
		}
		fmt.Fprintf(os.Stderr, "[APIKEY] id=%s account=%s name=%s expires=%s\n", key.ID, key.UserID, key.Name, key.ExpiresAt.Format(time.RFC3339))
		fmt.Fprintln(os.Stderr, "[APIKEY] The key below is shown once and is not stored; keep it in a secret store.")
		fmt.Println(secret)
	case "list":
		userID := ""
		if a := flags["account"]; a != "" {
			u, err := repo.GetUser(a)
			if err != nil || u == nil {
				u, err = repo.GetUserByEmail(a)
			}
			if err != nil || u == nil {
				log.Fatalf("account %q not found", a)
			}
			userID = u.ID
		}
		keys, err := repo.ListAPIKeys(userID)
		if err != nil {
			log.Fatalf("Listing API keys: %v", err)
		}
		for _, k := range keys {
			state := "active"
			if k.RevokedAt != nil {
				state = "revoked"
			} else if !time.Now().Before(k.ExpiresAt) {
				state = "expired"
			}
			last := "-"
			if k.LastUsedAt != nil {
				last = k.LastUsedAt.Format(time.RFC3339)
			}
			fmt.Printf("%s\t%s\t%s…\t%s\t%s\texpires=%s\tlastUsed=%s\n", k.ID, k.UserID, k.Prefix, k.Name, state, k.ExpiresAt.Format(time.RFC3339), last)
		}
	case "revoke":
		if len(positional) == 0 && len(args) > 1 {
			positional = args[1:2]
		}
		if len(positional) == 0 {
			log.Fatal(usage)
		}
		if err := revokeAPIKeyAudited(repo, positional[0], cliActor(flags["by"]), time.Now().UTC()); err != nil {
			log.Fatalf("Revoking API key: %v", err)
		}
		fmt.Printf("[APIKEY] %s revoked\n", positional[0])
	default:
		log.Fatal(usage)
	}
}

// cliActor is the actor written in the audit row of an administration command. The command line
// has no authentication of its own: the name given with --by is what the person at the keyboard
// claims, so it is marked as such and never looks like the name of a signed-in account.
func cliActor(by string) string {
	by = strings.TrimSpace(by)
	if by == "" {
		return "cli"
	}
	return "cli-claim:" + by
}

// revokeAPIKeyAudited revokes a key and writes the audit row of the revocation, which is not
// optional: when the row cannot be written the command fails (the key stays revoked, and the
// error says so), so that no revocation passes without a trace unnoticed.
func revokeAPIKeyAudited(repo repository.Repository, id, actor string, at time.Time) error {
	if err := repo.RevokeAPIKey(id, at); err != nil {
		return err
	}
	if err := repository.RecordAudit(repo, &model.AuditEntry{
		Timestamp:  at,
		Actor:      actor,
		Role:       model.RoleAdmin,
		Action:     "API_KEY_REVOKED",
		TargetType: "API_KEY",
		TargetID:   id,
	}); err != nil {
		return fmt.Errorf("key %s is revoked but its audit row could not be written: %w", id, err)
	}
	return nil
}
