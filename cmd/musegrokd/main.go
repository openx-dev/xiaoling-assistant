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
	stdruntime "runtime"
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
	"musegrok-local-linux/internal/vault"
	"musegrok-local-linux/internal/web"
	"musegrok-local-linux/internal/workstation"
)

func main() {
	defaultRoot := "./.xiaoling-data"
	if stdruntime.GOOS == "android" {
		defaultRoot = "/data/local/tmp/musegrok"
	}
	// Secure loopback-only default; non-loopback LAN clients require Bearer AuthToken!
	listenAddr := flag.String("listen", "127.0.0.1:18765", "HTTP listen address")
	rootDir := flag.String("root", defaultRoot, "Root directory for state and workspace")
	pidFile := flag.String("pidfile", "", "Optional path to write daemon PID")
	flag.Parse()

	netfix.InitAndroidLinuxNetworking()

	absRoot, err := filepath.Abs(*rootDir)
	if err != nil {
		absRoot = *rootDir
	}
	dataDir := filepath.Join(absRoot, "data")
	wsDir := filepath.Join(absRoot, "workspace")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		log.Fatalf("failed to create data dir %s: %v", dataDir, err)
	}
	if err := os.MkdirAll(wsDir, 0o755); err != nil {
		log.Fatalf("failed to create workspace dir %s: %v", wsDir, err)
	}

	effectivePidFile := *pidFile
	if effectivePidFile == "" {
		effectivePidFile = filepath.Join(absRoot, "daemon.pid")
	}
	_ = os.WriteFile(effectivePidFile, []byte(strconv.Itoa(os.Getpid())), 0o600)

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
	console := web.NewConsole(*listenAddr, absRoot, storeEngine, intelEngine, wsManager, gatekeeper, mcpSrv, orchestrator)
	console.BindV7Services(rtEngine, policyEngine, vaultMgr, budgetLedger, modelRouter)

	mux := http.NewServeMux()
	mux.HandleFunc("/mcp", mcpSrv.HandleStreamableHTTP)
	mux.HandleFunc("/mcp/", mcpSrv.HandleStreamableHTTP)
	mux.HandleFunc("/sse", mcpSrv.HandleLegacySSE)
	mux.HandleFunc("/messages", mcpSrv.HandleLegacyMessages)
	console.RegisterRoutes(mux)

	httpSrv := &http.Server{
		Addr:              *listenAddr,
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
	fmt.Printf(" 小灵助理 V%s (Muse×Grok Agent OS) ONLINE (%s) PID=%d\n", web.EngineVersion, *listenAddr, os.Getpid())
	fmt.Printf("================================================================\n")

	if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("server error: %v", err)
	}
}
