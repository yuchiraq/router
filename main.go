package main

import (
	"context"
	"crypto/tls"
	_ "embed"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"router/internal/clog"
	"router/internal/gpt"
	"router/internal/history"
	"router/internal/inventory"
	"router/internal/linehistory"
	"router/internal/logstream"
	"router/internal/notify"
	"router/internal/panel"
	"router/internal/proxy"
	"router/internal/reputation"
	"router/internal/securitychanges"
	"router/internal/stats"
	"router/internal/storage"

	"golang.org/x/crypto/acme/autocert"
)

//go:embed go.sum
var dependencySums string

func main() {
	if len(os.Args) == 3 && os.Args[1] == "--collect-disks" {
		if err := stats.WriteDiskSnapshot(os.Args[2]); err != nil {
			log.Fatal(err)
		}
		return
	}
	// Initialize storage
	fileStorage := storage.NewStorage("rules.json")
	store := storage.NewRuleStore(fileStorage)

	ipDB, dbErr := inventory.OpenIPDB("ipdb")
	if dbErr != nil {
		clog.Warnf("Local country/ASN data incomplete. Check the two MMDB files in ipdb.")
	}
	defer ipDB.Close()
	stats.SetIPDatabase(ipDB)
	var lists *reputation.Lists

	// Initialize stats
	stats := stats.New()
	stats.RecordMemory()
	stats.RecordCPU()
	stats.RecordDisks()
	stats.RecordSSHConnections()

	// Initialize log broadcaster
	broadcaster := logstream.New()
	log.SetOutput(logstream.NewConsoleMux(os.Stderr, broadcaster))

	// Suspicious IP reputation storage
	journal, err := history.Open("history", ipDB)
	var onBan func(storage.BanEvent)
	if err != nil {
		clog.Errorf("IP history unavailable, reputation protection remains enabled: %v", err)
	} else {
		onBan = journal.Ban
		lists = reputation.New("history/lists")
		if os.Getenv("ROUTER_BLOCKLISTS") != "0" && os.Getenv("ROUTER_PANEL_ONLY") != "1" {
			go lists.Run(context.Background())
		}
	}
	ipReputation := storage.NewIPReputationStoreWithSink("ip_reputation.json", onBan)
	if err := ipReputation.LastError(); err != "" {
		clog.Fatalf("IP reputation unavailable: %s. Restore the reputation file before starting Router.", err)
	}
	go ipReputation.StartMaintenance(context.Background())
	var securityLog *securitychanges.Store
	var lineStore *linehistory.Store
	monitorCtx, stopMonitor := context.WithCancel(context.Background())
	if journal != nil {
		lineStore, err = linehistory.Open("history")
		if err != nil {
			clog.Errorf("Speed history unavailable: %v", err)
		}
		securityLog, err = securitychanges.Open("history")
		if err != nil {
			clog.Errorf("Security history unavailable: %v", err)
		}
	}
	lineTests := panel.StartLineMonitor(monitorCtx, lineStore)
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-stop
		signal.Stop(stop)
		stopMonitor()
		lineTests.Wait()
		if lineStore != nil {
			lineStore.Close()
		}
		if securityLog != nil {
			securityLog.Close()
		}
		ipReputation.Cleanup()
		if journal != nil {
			if err := journal.Close(); err != nil {
				clog.Errorf("Closing IP history: %v", err)
			}
		}
		os.Exit(0)
	}()
	backupStore := storage.NewBackupStore("backup_config.json")
	notifyStore := storage.NewNotificationStore("notifications.json")
	gptStore := storage.NewGPTStore("gpt.json")
	gptClient := gpt.NewClient(gptStore)
	notifier := notify.NewTelegramNotifier(notifyStore)
	diskMonitor := notify.NewDiskMonitor(notifier)
	go func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			stats.RecordDisks(notifyStore.Get().DiskPaths...)
			diskMonitor.Check(time.Now(), stats.LatestDisks())
			<-ticker.C
		}
	}()
	backupStore.OnResult = func(err error, archivePath string) {
		if err != nil {
			notifier.Notify("backup_failure", "backup-failure", "❌ Backup failed\n"+err.Error())
			return
		}
		notifier.Notify("backup_success", "backup-success:"+archivePath, "✅ Backup completed\narchive: "+archivePath)
	}
	go backupStore.Start()

	// Start memory recording
	go func() {
		for {
			stats.RecordMemory()
			stats.RecordCPU()
			stats.RecordSSHConnections()
			time.Sleep(5 * time.Second)
		}
	}()

	// Admin panel hardening defaults for internet-facing deployments.
	adminUser := os.Getenv("ADMIN_USER")
	adminPass := os.Getenv("ADMIN_PASS")
	if adminUser == "" {
		adminUser = "admin"
	}
	panelAddr := strings.TrimSpace(os.Getenv("PANEL_ADDR"))
	if panelAddr == "" {
		panelAddr = "127.0.0.1:8162"
	}
	adminStore := storage.NewAdminStore("admin.json", adminUser, adminPass)
	if !adminStore.Ready() {
		clog.Fatalf("Admin credentials unavailable. For first setup set ADMIN_USER and a strong ADMIN_PASS (12-72 bytes); repair an existing admin.json instead of resetting it.")
	}
	passkeys, err := panel.NewPasskeys(os.Getenv("ROUTER_PASSKEY_ORIGIN"))
	if err != nil {
		clog.Warnf("Passkeys disabled: %v", err)
	}
	store.SetPanelAddress(panelAddr)
	store.SetServiceDownListener(func(event storage.ServiceOutage) {
		go notifier.NotifyServiceUnavailable(event)
	})
	go store.StartHealthChecks(context.Background())

	// --- Admin Panel ---
	go func() {
		panelMux := http.NewServeMux()
		panelHandler := panel.NewHandler(store, adminStore, stats, broadcaster, ipReputation, backupStore, notifyStore, gptStore, gptClient, notifier)
		panelHandler.SetDiskMonitor(diskMonitor)
		panelHandler.SetIPDatabase(ipDB)
		panelHandler.SetHistory(journal)
		panelHandler.StartSecurityLog(monitorCtx, securityLog)
		panelHandler.SetLists(lists)
		panelHandler.SetSpeedTest(lineTests)
		panelHandler.SetPasskeys(passkeys)

		// Serve static files
		panelMux.Handle("/static/", panel.StaticAssets("internal/panel/static"))

		panelMux.HandleFunc("/", panelHandler.Index)
		panelMux.HandleFunc("/login", panelHandler.Login)
		panelMux.HandleFunc("/passkeys/status", panelHandler.PasskeyStatus)
		panelMux.HandleFunc("/passkeys/login/begin", panelHandler.PasskeyLoginBegin)
		panelMux.HandleFunc("/passkeys/login/finish", panelHandler.PasskeyLoginFinish)
		panelMux.HandleFunc("/logout", panelHandler.Logout)
		panelMux.HandleFunc("/account", panelHandler.Account)
		panelMux.HandleFunc("/account/data", panelHandler.AccountData)
		panelMux.HandleFunc("/account/config", panelHandler.SaveAccountConfig)
		panelMux.HandleFunc("/account/password-access", panelHandler.SavePasswordAccess)
		panelMux.HandleFunc("/account/passkeys", panelHandler.PasskeyList)
		panelMux.HandleFunc("/account/passkeys/register/begin", panelHandler.PasskeyRegisterBegin)
		panelMux.HandleFunc("/account/passkeys/register/finish", panelHandler.PasskeyRegisterFinish)
		panelMux.HandleFunc("/account/passkeys/revoke", panelHandler.PasskeyRevoke)
		panelMux.HandleFunc("/stats", panelHandler.Stats)
		panelMux.HandleFunc("/diagnostics", panelHandler.DiagnosticsPage)
		panelMux.HandleFunc("/diagnostics/data", panelHandler.DiagnosticsData)
		panelMux.HandleFunc("/diagnostics/map", panelHandler.DiagnosticsMap)
		panelMux.HandleFunc("/diagnostics/history", panelHandler.DiagnosticsHistory)
		panelMux.HandleFunc("/diagnostics/protection", panelHandler.DiagnosticsProtection)
		panelMux.HandleFunc("/diagnostics/visits", panelHandler.DiagnosticsVisits)
		panelMux.HandleFunc("/diagnostics/addresses", panelHandler.DiagnosticAddresses)
		panelMux.HandleFunc("/diagnostics/local", panelHandler.DiagnosticsLocal)
		panelMux.HandleFunc("/diagnostics/recheck", panelHandler.DiagnosticsRecheck)
		panelMux.HandleFunc("/diagnostics/run", panelHandler.DiagnosticsRun)
		panelMux.HandleFunc("/diagnostics/cancel", panelHandler.DiagnosticsCancel)
		panelMux.HandleFunc("/backups", panelHandler.Backups)
		panelMux.HandleFunc("/notifications", panelHandler.Notifications)
		panelMux.HandleFunc("/settings", panelHandler.Settings)
		panelMux.HandleFunc("/stats/data", panelHandler.StatsData)
		panelMux.HandleFunc("/stats/speedtest", panelHandler.SpeedTest)
		panelMux.HandleFunc("/stats/speedtest/history", panelHandler.SpeedHistory)
		panelMux.HandleFunc("/backups/data", panelHandler.BackupsData)
		panelMux.HandleFunc("/backups/config", panelHandler.SaveBackupsConfig)
		panelMux.HandleFunc("/backups/delete", panelHandler.DeleteBackupJob)
		panelMux.HandleFunc("/backups/run", panelHandler.RunBackupNow)
		panelMux.HandleFunc("/notifications/data", panelHandler.NotificationsData)
		panelMux.HandleFunc("/notifications/config", panelHandler.SaveNotificationsConfig)
		panelMux.HandleFunc("/notifications/test", panelHandler.TestNotification)
		panelMux.HandleFunc("/settings/data", panelHandler.SettingsData)
		panelMux.HandleFunc("/settings/config", panelHandler.SaveSettingsConfig)
		panelMux.HandleFunc("/telegram/webhook", panelHandler.TelegramWebhook)
		panelMux.HandleFunc("/stats/ban", panelHandler.BanSuspiciousIP)
		panelMux.HandleFunc("/stats/unban", panelHandler.UnbanSuspiciousIP)
		panelMux.HandleFunc("/stats/remove", panelHandler.RemoveSuspiciousIP)
		panelMux.HandleFunc("/ws/logs", panelHandler.Logs)
		panelMux.HandleFunc("/add", panelHandler.AddRule)
		panelMux.HandleFunc("/rule/maintenance", panelHandler.RuleMaintenance)
		panelMux.HandleFunc("/rule/go-project", panelHandler.RuleGoProject)
		panelMux.HandleFunc("/routes/status", panelHandler.RouteStatuses)
		panelMux.HandleFunc("/maintenance-preview", panelHandler.MaintenancePreview)
		panelMux.HandleFunc("/_router/maintenance/assets/", func(w http.ResponseWriter, r *http.Request) {
			if !proxy.ServeMaintenanceAsset(w, r) {
				http.NotFound(w, r)
			}
		})
		panelMux.HandleFunc("/remove", panelHandler.RemoveRule)
		clog.Infof("Starting admin panel on %s", panelAddr)
		panelServer := &http.Server{Addr: panelAddr, Handler: panel.SecurityHeaders(panelMux), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 << 10}
		panelHandler.StartReviews(context.Background(), panelServer, dependencySums)
		if err := panelServer.ListenAndServe(); err != nil {
			clog.Fatalf("Failed to start admin panel: %v", err)
		}
	}()

	// --- Proxy (Ports 80 & 443) ---
	if os.Getenv("ROUTER_PANEL_ONLY") == "1" {
		clog.Infof("Panel-only mode: HTTP/HTTPS proxy listeners are disabled")
		select {}
	}
	proxyHandler := proxy.NewProxy(store, stats, ipReputation, notifier)
	if journal != nil {
		proxyHandler.SetVisitSink(journal.RecordVisit)
	}
	proxyMux := http.NewServeMux()
	proxyMux.Handle("/", proxyHandler)

	// Autocert for automatic HTTPS certificates
	certManager := &autocert.Manager{
		Prompt:     autocert.AcceptTOS,
		HostPolicy: store.HostPolicy, // Use the rule store to validate hosts
		Cache:      autocert.DirCache("certs"),
	}

	// HTTPS server
	server := &http.Server{
		Addr:              ":443",
		Handler:           proxyMux,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       90 * time.Second,
		MaxHeaderBytes:    64 << 10,
		TLSConfig: &tls.Config{
			GetCertificate: certManager.GetCertificate,
			MinVersion:     tls.VersionTLS12,
		},
	}

	// HTTP server (for ACME challenge and redirecting to HTTPS)
	go func() {
		clog.Infof("Starting HTTP server on :80")
		httpServer := &http.Server{Addr: ":80", Handler: certManager.HTTPHandler(nil), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 << 10}
		if err := httpServer.ListenAndServe(); err != nil {
			clog.Fatalf("HTTP server error: %v", err)
		}
	}()

	// Start HTTPS server
	clog.Infof("Starting HTTPS server on :443")
	if err := server.ListenAndServeTLS("", ""); err != nil {
		clog.Fatalf("HTTPS server error: %v", err)
	}
}
