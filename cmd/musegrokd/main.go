package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata"

	"musegrok-local-linux/internal/agent"
	"musegrok-local-linux/internal/intel"
	"musegrok-local-linux/internal/mcp"
	"musegrok-local-linux/internal/netfix"
	"musegrok-local-linux/internal/openclaw"
	"musegrok-local-linux/internal/policy"
	"musegrok-local-linux/internal/router"
	v7rt "musegrok-local-linux/internal/runtime"
	"musegrok-local-linux/internal/sentinel"
	"musegrok-local-linux/internal/store"
	"musegrok-local-linux/internal/tenant"
	"musegrok-local-linux/internal/vault"
	"musegrok-local-linux/internal/web"
	"musegrok-local-linux/internal/workstation"
)

func main() {
	// Secure loopback-only default; non-loopback LAN clients require Bearer AuthToken in local mode!
	listenAddr := flag.String("listen", "127.0.0.1:18765", "HTTP listen address")
	rootDir := flag.String("root", "/data/local/tmp/musegrok", "Root directory for state and workspace")
	pidFile := flag.String("pidfile", "", "Optional path to write daemon PID")
	deployModeFlag := flag.String("mode", "local", "Deployment mode: local (standalone single-user) or cloud (multi-tenant server)")
	corsOriginsFlag := flag.String("cors-origins", "", "Comma-separated allowed CORS origins in cloud mode (or *)")
	flag.Parse()

	modeExplicit := false
	corsExplicit := false
	flag.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "mode":
			modeExplicit = true
		case "cors-origins":
			corsExplicit = true
		}
	})

	mode := strings.ToLower(strings.TrimSpace(*deployModeFlag))
	if !modeExplicit {
		if envMode := strings.ToLower(strings.TrimSpace(os.Getenv("XIAOLING_DEPLOY_MODE"))); envMode != "" {
			mode = envMode
		}
	}
	if mode != "local" && mode != "cloud" {
		log.Fatalf("unsupported -mode %q (expected 'local' or 'cloud')", mode)
	}

	corsOrigins := strings.TrimSpace(*corsOriginsFlag)
	if !corsExplicit {
		if envCORS := strings.TrimSpace(os.Getenv("XIAOLING_CORS_ORIGINS")); envCORS != "" {
			corsOrigins = envCORS
		}
	}

	netfix.InitAndroidLinuxNetworking()

	absRoot, err := filepath.Abs(*rootDir)
	if err != nil {
		absRoot = *rootDir
	}
	if err := os.MkdirAll(absRoot, 0o700); err != nil {
		log.Fatalf("failed to create root dir %s: %v", absRoot, err)
	}

	effectivePidFile := *pidFile
	if effectivePidFile == "" {
		effectivePidFile = filepath.Join(absRoot, "daemon.pid")
	}
	_ = os.WriteFile(effectivePidFile, []byte(strconv.Itoa(os.Getpid())), 0o600)

	if mode == "cloud" {
		runCloudMode(*listenAddr, absRoot, corsOrigins)
		return
	}

	runLocalMode(*listenAddr, absRoot, corsOrigins)
}

func runCloudMode(listenAddr, absRoot, corsOrigins string) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tenantMgr, err := tenant.NewManager(ctx, absRoot, listenAddr, corsOrigins)
	if err != nil {
		log.Fatalf("failed to init multi-tenant cloud manager: %v", err)
	}
	defer tenantMgr.StopAll()

	dispatcher := web.NewCloudDispatcher(tenantMgr, corsOrigins)
	httpSrv := &http.Server{
		Addr:              listenAddr,
		Handler:           dispatcher,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       65 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	stopDaemon := func() {
		log.Printf("[xiaoling-cloud] shutting down multi-tenant server gracefully...")
		cancel()
		tenantMgr.StopAll()
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutCancel()
		_ = httpSrv.Shutdown(shutCtx)
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		stopDaemon()
	}()

	fmt.Printf("================================================================\n")
	fmt.Printf(" 小灵助理 V%s [CLOUD MULTI-TENANT] ONLINE (%s) PID=%d\n", web.EngineVersion, listenAddr, os.Getpid())
	fmt.Printf("================================================================\n")

	if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("cloud server error: %v", err)
	}
}

func runLocalMode(listenAddr, absRoot, corsOrigins string) {
	dataDir := filepath.Join(absRoot, "data")
	wsDir := filepath.Join(absRoot, "workspace")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		log.Fatalf("failed to create data dir %s: %v", dataDir, err)
	}
	if err := os.MkdirAll(wsDir, 0o755); err != nil {
		log.Fatalf("failed to create workspace dir %s: %v", wsDir, err)
	}

	storeEngine, err := store.NewEngine(dataDir)
	if err != nil {
		log.Fatalf("failed to init store engine: %v", err)
	}

	vaultMgr, err := vault.NewManager(dataDir)
	if err != nil {
		log.Fatalf("failed to init vault manager: %v", err)
	}
	policyEngine, err := policy.NewEngine(dataDir, vaultMgr)
	if err != nil {
		log.Fatalf("failed to init policy engine: %v", err)
	}
	budgetLedger, err := router.NewBudgetLedger(dataDir)
	if err != nil {
		log.Fatalf("failed to init budget ledger: %v", err)
	}
	ocClient := openclaw.NewClient(dataDir)
	modelRouter, err := router.NewModelRouter(dataDir, vaultMgr, budgetLedger, ocClient)
	if err != nil {
		log.Fatalf("failed to init model router: %v", err)
	}

	intelEngine := intel.NewEngineWithDataDir(dataDir)
	intelEngine.SetRouter(modelRouter)
	intelEngine.SetPromptGuard(policyEngine.PromptGuard())

	gatekeeper := sentinel.NewGatekeeperWithPolicy(wsDir, policyEngine, vaultMgr)
	wsManager, err := workstation.NewManager(wsDir, gatekeeper, storeEngine, intelEngine)
	if err != nil {
		log.Fatalf("failed to init workstation: %v", err)
	}

	// Ensure default local/public connectors are initialized for personal & work workspaces if empty
	connHub := wsManager.ConnectorHub()
	connHub.SetCredentialResolver(func(handle string) (string, error) {
		h := strings.TrimSpace(handle)
		if strings.HasPrefix(h, "vault:") {
			connKey := strings.TrimPrefix(h, "vault:")
			lease, err := vaultMgr.IssueLease(connKey, "", 2*time.Minute)
			if err != nil {
				return "", err
			}
			res, err := vaultMgr.ResolveLease(lease.Handle, "")
			if err != nil {
				return "", err
			}
			return res.Secret, nil
		}
		res, err := vaultMgr.ResolveLease(h, "")
		if err != nil {
			return "", err
		}
		return res.Secret, nil
	})
	for _, wsID := range []string{"personal", "work"} {
		if len(connHub.ListConnections(wsID)) == 0 {
			_, _ = connHub.ConnectDirect(wsID, "web_search", "public", []string{"read"}, "")
			_, _ = connHub.ConnectDirect(wsID, "workspace_files", "local", []string{"read", "create"}, "")
			_, _ = connHub.ConnectDirect(wsID, "email", "owner@xiaoling.local", []string{"read", "draft", "send"}, "")
			_, _ = connHub.ConnectDirect(wsID, "calendar", "owner@xiaoling.local", []string{"read", "draft", "create"}, "")
		}
	}

	rtEngine := v7rt.NewEngine(storeEngine, wsDir)
	rtEngine.BindV7Stack(policyEngine, budgetLedger, modelRouter, connHub, wsManager.ArtifactVault())

	orchestrator := agent.NewOrchestrator(storeEngine, intelEngine, wsManager, gatekeeper)
	orchestrator.SetRuntimeEngine(rtEngine)
	wsManager.SetGoalAlertHandler(func(title, summary string) {
		orchestrator.PushNotification("🛰️ "+title, summary)
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	wsManager.StartGoalScheduler(ctx)
	rtEngine.Start(ctx)
	defer rtEngine.Stop()

	publicURLFn := func(r *http.Request) string {
		if r != nil && r.Host != "" {
			scheme := "http"
			if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
				scheme = "https"
			}
			return scheme + "://" + r.Host
		}
		return "http://127.0.0.1:18765"
	}

	mcpSrv := mcp.NewServer(storeEngine, intelEngine, wsManager, gatekeeper, publicURLFn)
	console := web.NewConsole(listenAddr, absRoot, storeEngine, intelEngine, wsManager, gatekeeper, mcpSrv, orchestrator)
	console.BindV7Services(rtEngine, policyEngine, vaultMgr, budgetLedger, modelRouter)
	console.SetDeployConfig("local", corsOrigins)

	mux := http.NewServeMux()
	mux.HandleFunc("/mcp", mcpSrv.HandleStreamableHTTP)
	mux.HandleFunc("/mcp/", mcpSrv.HandleStreamableHTTP)
	mux.HandleFunc("/sse", mcpSrv.HandleLegacySSE)
	mux.HandleFunc("/messages", mcpSrv.HandleLegacyMessages)
	console.RegisterRoutes(mux)

	httpSrv := &http.Server{
		Addr:              listenAddr,
		Handler:           console.GuardMiddleware(mux),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       65 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	stopDaemon := func() {
		log.Printf("[xiaoling-agent] shutting down gracefully...")
		cancel()
		rtEngine.Stop()
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutCancel()
		_ = httpSrv.Shutdown(shutCtx)
	}
	console.SetShutdownFunc(stopDaemon)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		stopDaemon()
	}()

	fmt.Printf("================================================================\n")
	fmt.Printf(" 小灵助理 V%s (Muse×Grok Agent OS) ONLINE (%s) PID=%d\n", web.EngineVersion, listenAddr, os.Getpid())
	fmt.Printf("================================================================\n")

	if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("server error: %v", err)
	}
}
