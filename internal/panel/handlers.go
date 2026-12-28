package panel

import (
	"crypto/subtle"
	"encoding/json"
	"html/template"
	"net/http"
	"router/internal/clog"
	"strconv"
	"strings"
	"time"

	"router/internal/gpt"
	"router/internal/history"
	"router/internal/inventory"
	"router/internal/logstream"
	"router/internal/notify"
	"router/internal/reputation"
	"router/internal/securitychanges"
	"router/internal/stats"
	"router/internal/storage"

	"github.com/gorilla/websocket"
)

var upgrader = websocket.Upgrader{
	HandshakeTimeout: 5 * time.Second,
	CheckOrigin: func(r *http.Request) bool {
		origin := r.Header.Get("Origin")
		if origin == "" {
			return true // non-browser clients
		}

		return sameOrigin(r, origin)
	},
}

// Handler holds all dependencies for the web panel
type Handler struct {
	hostMonitoring bool
	ipDB           *inventory.IPDB
	lists          *reputation.Lists
	store          *storage.RuleStore
	adminStore     *storage.AdminStore
	auth           *authState
	templates      map[string]*template.Template
	stats          *stats.Stats
	broadcaster    *logstream.Broadcaster
	ipStore        *storage.IPReputationStore
	backupStore    *storage.BackupStore
	notifyStore    *storage.NotificationStore
	gptStore       *storage.GPTStore
	gptClient      *gpt.Client
	notifier       *notify.TelegramNotifier
	diskMonitor    *notify.DiskMonitor
	speedTest      *SpeedTest
	passkeys       *Passkeys
	diagnostics    *Diagnostics
	history        *history.Store
	securityLog    *securitychanges.Store
	activity       siteWindow
	reviews        *reviewMonitor
}

func (h *Handler) SetDiskMonitor(m *notify.DiskMonitor) { h.diskMonitor = m }

func (h *Handler) notificationData() map[string]interface{} {
	data := map[string]interface{}{"config": h.notifyStore.Get()}
	if h.diskMonitor != nil {
		data["monitor"] = h.diskMonitor.Status(time.Now())
	}
	if h.stats != nil {
		data["disks"] = h.stats.GetDiskData()
		data["unavailable"] = h.stats.UnavailableDisks()
	}
	return data
}

// NewHandler creates a new panel handler
func NewHandler(store *storage.RuleStore, adminStore *storage.AdminStore, stats *stats.Stats, broadcaster *logstream.Broadcaster, ipStore *storage.IPReputationStore, backupStore *storage.BackupStore, notifyStore *storage.NotificationStore, gptStore *storage.GPTStore, gptClient *gpt.Client, notifier *notify.TelegramNotifier) *Handler {
	templates := make(map[string]*template.Template)

	// Parse templates
	templates["index"] = template.Must(template.ParseFiles(
		"internal/panel/templates/layout.html",
		"internal/panel/templates/index.html",
	))
	templates["maintenance"] = template.Must(template.ParseFiles(
		"internal/panel/templates/maintenance.html",
	))
	templates["login"] = template.Must(template.ParseFiles("internal/panel/static/login.html"))

	return &Handler{
		diagnostics: NewDiagnostics(),
		store:       store,
		adminStore:  adminStore,
		auth:        newAuthState(),
		templates:   templates,
		stats:       stats,
		broadcaster: broadcaster,
		ipStore:     ipStore,
		backupStore: backupStore,
		notifyStore: notifyStore,
		gptStore:    gptStore,
		gptClient:   gptClient,
		notifier:    notifier,
	}
}

// basicAuth is a middleware for session-based authentication
func (h *Handler) basicAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if h.adminStore == nil {
			http.Error(w, "Учётная запись администратора недоступна", http.StatusServiceUnavailable)
			return
		}
		if h.isAuthenticated(r) {
			if !protectMutation(w, r) {
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		if strings.Contains(r.Header.Get("Accept"), "application/json") || strings.HasPrefix(r.URL.Path, "/ws/") {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		http.Redirect(w, r, "/login", http.StatusFound)
	}
}

// render executes the correct template, ensuring page data is passed
func (h *Handler) render(w http.ResponseWriter, _ *http.Request, name string, data interface{}) {
	tmpl, ok := h.templates[name]
	if !ok {
		http.Error(w, "Template not found", http.StatusInternalServerError)
		return
	}

	// This structure is passed to the template
	templateData := map[string]interface{}{
		"Page": name,
		"Data": data,
	}

	if err := tmpl.ExecuteTemplate(w, "layout", templateData); err != nil {
		clog.Errorf("Error executing template %s: %v", name, err)
		http.Error(w, "Error rendering page", http.StatusInternalServerError)
	}
}

func (h *Handler) serveStaticAuth(path string) http.HandlerFunc {
	return h.basicAuth(func(w http.ResponseWriter, r *http.Request) {
		http.ServeFile(w, r, path)
	})
}

func writeJSON(w http.ResponseWriter, payload interface{}) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(payload); err != nil {
		clog.Errorf("json encode failed: %v", err)
	}
}

// Index serves the main page with the list of rules
func (h *Handler) Index(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	h.basicAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			maintenance := r.FormValue("maintenance") == "on"
			if err := h.store.SetMaintenanceMode(maintenance); err != nil {
				http.Error(w, "Не удалось сохранить режим обслуживания. Изменения не применены.", http.StatusInternalServerError)
				return
			}
			if strings.Contains(r.Header.Get("Accept"), "application/json") {
				writeJSON(w, map[string]interface{}{"maintenance": maintenance})
				return
			}
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}

		w.Header().Set("Cache-Control", "no-store")
		rules := h.store.All()
		panelHosts := map[string]bool{}
		projects := availableGoProjects()
		autoProjects := map[string]string{}
		for _, rule := range rules {
			panelHosts[rule.Host] = h.store.IsPanelTarget(rule.Target)
			auto := *rule
			auto.GoProject = ""
			autoProjects[rule.Host] = resolvedGoProject(&auto, projects)
		}
		data := map[string]interface{}{
			"Rules":           rules,
			"PanelHosts":      panelHosts,
			"GoProjects":      projects,
			"AutoProjects":    autoProjects,
			"MaintenanceMode": h.store.IsMaintenanceMode(),
		}
		h.render(w, r, "index", data)
	}).ServeHTTP(w, r)
}

// Stats serves the statistics page by sending the static HTML file
func (h *Handler) Stats(w http.ResponseWriter, r *http.Request) {
	h.serveStaticAuth("internal/panel/static/stats.html").ServeHTTP(w, r)
}

func (h *Handler) MaintenancePreview(w http.ResponseWriter, r *http.Request) {
	h.basicAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if err := h.templates["maintenance"].Execute(w, map[string]bool{"Preview": true, "Automatic": true}); err != nil {
			clog.Errorf("maintenance preview: %v", err)
		}
	}).ServeHTTP(w, r)
}

func (h *Handler) RouteStatuses(w http.ResponseWriter, r *http.Request) {
	h.basicAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		rows := []map[string]interface{}{}
		for _, rule := range h.store.All() {
			rows = append(rows, map[string]interface{}{
				"host": rule.Host, "maintenance": rule.Maintenance, "down": rule.ServiceDown,
				"checkedAt": rule.HealthCheckedAt, "error": rule.HealthError, "panel": h.store.IsPanelTarget(rule.Target),
			})
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, map[string]interface{}{"rules": rows, "maintenance": h.store.IsMaintenanceMode()})
	}).ServeHTTP(w, r)
}

// Backups serves backup management page.
func (h *Handler) Backups(w http.ResponseWriter, r *http.Request) {
	h.serveStaticAuth("internal/panel/static/backups.html").ServeHTTP(w, r)
}

// Notifications serves notification settings page.
func (h *Handler) Notifications(w http.ResponseWriter, r *http.Request) {
	h.serveStaticAuth("internal/panel/static/notifications.html").ServeHTTP(w, r)
}

// Settings serves GPT settings page.
func (h *Handler) Settings(w http.ResponseWriter, r *http.Request) {
	h.serveStaticAuth("internal/panel/static/settings.html").ServeHTTP(w, r)
}

// AddRule adds a new routing rule
func (h *Handler) AddRule(w http.ResponseWriter, r *http.Request) {
	h.basicAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		host := strings.ToLower(strings.TrimSpace(r.FormValue("host")))
		target := strings.TrimSpace(r.FormValue("target"))
		if host == "" || target == "" {
			http.Error(w, "Укажите домен и адрес сервиса", http.StatusBadRequest)
			return
		}
		if _, err := storage.ParseTarget(target); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		h.createRoute(w, r, host, target)
	}).ServeHTTP(w, r)
}

// RemoveRule removes a routing rule
func (h *Handler) RemoveRule(w http.ResponseWriter, r *http.Request) {
	h.basicAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		host := r.FormValue("host")
		if host == "" {
			http.Error(w, "Host is required", http.StatusBadRequest)
			return
		}
		if err := h.store.Remove(host); err != nil {
			http.Error(w, "Не удалось удалить маршрут. Проверьте доступ к файлу правил", http.StatusInternalServerError)
			return
		}
		http.Redirect(w, r, "/", http.StatusFound)
	}).ServeHTTP(w, r)
}

// RuleMaintenance toggles maintenance mode for a specific rule.
func (h *Handler) RuleMaintenance(w http.ResponseWriter, r *http.Request) {
	h.basicAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		host := r.FormValue("host")
		if host == "" {
			http.Error(w, "Host is required", http.StatusBadRequest)
			return
		}
		maintenance := r.FormValue("maintenance") == "on"
		if err := h.store.SetRuleMaintenance(host, maintenance); err != nil {
			http.Error(w, "Не удалось изменить обслуживание. Проверьте маршрут, доступ к файлу правил и что это не адрес панели управления.", http.StatusBadRequest)
			return
		}
		if strings.Contains(r.Header.Get("Accept"), "application/json") {
			writeJSON(w, map[string]interface{}{"maintenance": maintenance})
			return
		}
		http.Redirect(w, r, "/", http.StatusFound)
	}).ServeHTTP(w, r)
}

// StatsData provides stats data as JSON
func (h *Handler) StatsData(w http.ResponseWriter, r *http.Request) {
	h.basicAuth(func(w http.ResponseWriter, r *http.Request) {
		// Sampling belongs to the background collector, not every browser poll.
		suspicious := []storage.SuspiciousIP{}
		autoBanned := []storage.SuspiciousIP{}
		reputationError := ""
		if h.ipStore != nil {
			suspicious = h.ipStore.List()
			reputationError = h.ipStore.LastError()
		}
		requestData := h.stats.GetRequestData()
		memoryLabels, memoryValues, memoryPercents := h.stats.GetMemoryData()
		cpuLabels, cpuPercents := h.stats.GetCPUData()
		diskData := h.stats.GetDiskData()
		warning, critical := 85, 95
		if h.notifyStore != nil {
			cfg := h.notifyStore.Get()
			warning, critical = cfg.DiskWarning, cfg.DiskCritical
		}
		countryData := h.stats.GetCountryData()
		sshData := h.stats.GetSSHData()
		sessions, _ := sshData["sessions"].([]map[string]interface{})
		addresses := make([]string, 0, len(suspicious)+len(sessions))
		for _, session := range sessions {
			if ip, ok := session["ip"].(string); ok {
				addresses = append(addresses, ip)
			}
		}
		// Both reputation lists should reflect the same snapshot.
		for _, entry := range suspicious {
			addresses = append(addresses, entry.IP)
			if entry.Banned && entry.AutoBanned {
				autoBanned = append(autoBanned, entry)
			}
		}

		data := map[string]interface{}{
			"addressBook":     h.addressBook(addresses),
			"reputationError": reputationError,
			"requests":        requestData,
			"memory": map[string]interface{}{
				"labels":   memoryLabels,
				"values":   memoryValues,
				"percents": memoryPercents,
			},
			"cpu": map[string]interface{}{
				"labels":   cpuLabels,
				"percents": cpuPercents,
			},
			"disks":           diskData,
			"diskUnavailable": h.stats.UnavailableDisks(),
			"diskWarning":     warning,
			"diskCritical":    critical,
			"countries":       countryData,
			"ssh":             sshData,
			"suspicious":      suspicious,
			"autoBanned":      autoBanned,
		}

		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(data); err != nil {
			clog.Errorf("Error encoding stats data: %v", err)
		}
	}).ServeHTTP(w, r)
}

// Logs handles the websocket connection for logs
func (h *Handler) Logs(w http.ResponseWriter, r *http.Request) {
	h.basicAuth(func(w http.ResponseWriter, r *http.Request) {
		// Subscribe before acknowledging the handshake so the first live log isn't lost.
		ch := make(chan []byte, 256)
		h.broadcaster.AddListener(ch)
		defer h.broadcaster.RemoveListener(ch)

		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			clog.Errorf("Failed to upgrade to websockets: %v", err)
			return
		}
		defer conn.Close()
		conn.SetReadLimit(1024)
		_ = conn.SetReadDeadline(time.Now().Add(45 * time.Second))
		conn.SetPongHandler(func(string) error { return conn.SetReadDeadline(time.Now().Add(45 * time.Second)) })
		disconnected := make(chan struct{})
		go func() {
			defer close(disconnected)
			for {
				if _, _, err := conn.ReadMessage(); err != nil {
					return
				}
			}
		}()

		heartbeat := time.NewTicker(15 * time.Second)
		defer heartbeat.Stop()
		for {
			select {
			case <-disconnected:
				return
			case <-heartbeat.C:
				if !h.isAuthenticated(r) {
					return
				}
				if err := conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(5*time.Second)); err != nil {
					return
				}
			case msg := <-ch:
				if !h.isAuthenticated(r) {
					return
				}
				_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
				if err := conn.WriteMessage(websocket.TextMessage, msg); err != nil {
					return
				}
			}
		}
	}).ServeHTTP(w, r)
}

// BanSuspiciousIP bans suspicious IP manually from admin panel.
func (h *Handler) BanSuspiciousIP(w http.ResponseWriter, r *http.Request) {
	h.basicAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		ip := r.FormValue("ip")
		if !storage.ValidReputationIP(ip) {
			http.Error(w, "Укажите корректный IPv4/IPv6, кроме loopback и служебных адресов", http.StatusBadRequest)
			return
		}
		if h.ipStore == nil {
			http.Error(w, "ip storage is disabled", http.StatusServiceUnavailable)
			return
		}
		h.ipStore.Ban(ip)
		if h.ipStore.LastError() != "" {
			http.Error(w, "Блокировка применена в памяти, но не сохранена на диск", http.StatusInternalServerError)
			return
		}
		if !h.ipStore.IsBanned(ip) {
			http.Error(w, "Лимит активных блокировок достигнут", http.StatusConflict)
			return
		}
		if h.notifier != nil {
			h.notifier.Notify("manual_ban", "manual-ban:"+ip, "⛔️ Manual ban\nip: "+ip)
		}
		w.WriteHeader(http.StatusNoContent)
	}).ServeHTTP(w, r)
}

// UnbanSuspiciousIP removes IP from ban list manually from admin panel.
func (h *Handler) UnbanSuspiciousIP(w http.ResponseWriter, r *http.Request) {
	h.basicAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		ip := r.FormValue("ip")
		if !storage.ValidReputationIP(ip) {
			http.Error(w, "Некорректный IP", http.StatusBadRequest)
			return
		}
		if h.ipStore == nil {
			http.Error(w, "ip storage is disabled", http.StatusServiceUnavailable)
			return
		}
		h.ipStore.Unban(ip)
		if h.ipStore.LastError() != "" {
			http.Error(w, "Разблокировка применена в памяти, но не сохранена на диск", http.StatusInternalServerError)
			return
		}
		if h.notifier != nil {
			h.notifier.Notify("manual_unban", "manual-unban:"+ip, "✅ Manual unban\nip: "+ip)
		}
		w.WriteHeader(http.StatusNoContent)
	}).ServeHTTP(w, r)
}

// RemoveSuspiciousIP deletes IP from suspicious list manually from admin panel.
func (h *Handler) RemoveSuspiciousIP(w http.ResponseWriter, r *http.Request) {
	h.basicAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		ip := r.FormValue("ip")
		if !storage.ValidReputationIP(ip) {
			http.Error(w, "Некорректный IP", http.StatusBadRequest)
			return
		}
		if h.ipStore == nil {
			http.Error(w, "ip storage is disabled", http.StatusServiceUnavailable)
			return
		}
		if h.ipStore.IsBanned(ip) {
			http.Error(w, "cannot remove banned ip; unban first", http.StatusBadRequest)
			return
		}
		h.ipStore.Remove(ip)
		if h.ipStore.LastError() != "" {
			http.Error(w, "Удаление применено в памяти, но не сохранено на диск", http.StatusInternalServerError)
			return
		}
		if h.notifier != nil {
			h.notifier.Notify("manual_remove", "manual-remove:"+ip, "🧹 Removed from suspicious list\nip: "+ip)
		}
		w.WriteHeader(http.StatusNoContent)
	}).ServeHTTP(w, r)
}

// BackupsData returns backup jobs and existing archives.
func (h *Handler) BackupsData(w http.ResponseWriter, r *http.Request) {
	h.basicAuth(func(w http.ResponseWriter, r *http.Request) {
		if h.backupStore == nil {
			http.Error(w, "backup storage is disabled", http.StatusServiceUnavailable)
			return
		}
		jobs, entries, lastError := h.backupStore.Get()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"jobs":      jobs,
			"entries":   entries,
			"lastError": lastError,
		})
	}).ServeHTTP(w, r)
}

// SaveBackupsConfig upserts one backup job configuration.
func (h *Handler) SaveBackupsConfig(w http.ResponseWriter, r *http.Request) {
	h.basicAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if h.backupStore == nil {
			http.Error(w, "backup storage is disabled", http.StatusServiceUnavailable)
			return
		}

		sourcesRaw := r.FormValue("sources")
		sources := []string{}
		for _, line := range strings.Split(sourcesRaw, "\n") {
			line = strings.TrimSpace(line)
			if line != "" {
				sources = append(sources, line)
			}
		}

		interval, _ := strconv.Atoi(r.FormValue("intervalMinutes"))
		keep, _ := strconv.Atoi(r.FormValue("keepCopies"))

		job := h.backupStore.UpsertJob(storage.BackupJob{
			ID:              strings.TrimSpace(r.FormValue("id")),
			Name:            strings.TrimSpace(r.FormValue("name")),
			Sources:         sources,
			DestinationDir:  strings.TrimSpace(r.FormValue("destinationDir")),
			IntervalMinutes: interval,
			KeepCopies:      keep,
			Enabled:         r.FormValue("enabled") == "on",
		})

		writeJSON(w, map[string]interface{}{"job": job})
	}).ServeHTTP(w, r)
}

// DeleteBackupJob removes one backup job.
func (h *Handler) DeleteBackupJob(w http.ResponseWriter, r *http.Request) {
	h.basicAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if h.backupStore == nil {
			http.Error(w, "backup storage is disabled", http.StatusServiceUnavailable)
			return
		}
		id := strings.TrimSpace(r.FormValue("id"))
		if id == "" {
			http.Error(w, "id is required", http.StatusBadRequest)
			return
		}
		h.backupStore.DeleteJob(id)
		w.WriteHeader(http.StatusNoContent)
	}).ServeHTTP(w, r)
}

// RunBackupNow starts backup immediately for selected job.
func (h *Handler) RunBackupNow(w http.ResponseWriter, r *http.Request) {
	h.basicAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if h.backupStore == nil {
			http.Error(w, "backup storage is disabled", http.StatusServiceUnavailable)
			return
		}
		id := strings.TrimSpace(r.FormValue("id"))
		if id == "" {
			http.Error(w, "id is required", http.StatusBadRequest)
			return
		}
		if err := h.backupStore.RunJobNow(id); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}).ServeHTTP(w, r)
}

// TelegramWebhook handles bot callback actions (ban buttons).
func (h *Handler) TelegramWebhook(w http.ResponseWriter, r *http.Request) {
	clog.Infof("Telegram webhook: request received method=%s remote=%s", r.Method, r.RemoteAddr)
	if r.Method != http.MethodPost {
		clog.Warnf("Telegram webhook: invalid method=%s", r.Method)
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if h.notifyStore == nil || h.notifier == nil {
		clog.Warnf("Telegram webhook: notifier is disabled")
		http.Error(w, "notifier is disabled", http.StatusServiceUnavailable)
		return
	}
	cfg := h.notifyStore.Get()
	if cfg.WebhookSecret == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Telegram-Bot-Api-Secret-Token")), []byte(cfg.WebhookSecret)) != 1 {
		clog.Warnf("Telegram webhook: invalid secret token")
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	var update struct {
		CallbackQuery struct {
			Data    string `json:"data"`
			Message struct {
				Chat struct {
					ID int64 `json:"id"`
				} `json:"chat"`
			} `json:"message"`
		} `json:"callback_query"`
		Message struct {
			Text string `json:"text"`
			Chat struct {
				ID int64 `json:"id"`
			} `json:"chat"`
		} `json:"message"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := json.NewDecoder(r.Body).Decode(&update); err != nil {
		clog.Errorf("Telegram webhook: failed to decode update: %v", err)
		http.Error(w, "Bad request", http.StatusBadRequest)
		return
	}
	if update.Message.Chat.ID != 0 && h.notifyStore != nil {
		h.notifyStore.RememberKnownChatID(update.Message.Chat.ID)
	}
	if update.CallbackQuery.Message.Chat.ID != 0 && h.notifyStore != nil {
		h.notifyStore.RememberKnownChatID(update.CallbackQuery.Message.Chat.ID)
	}

	if update.CallbackQuery.Data == "" {
		if strings.TrimSpace(update.Message.Text) == "" {
			clog.Debugf("Telegram webhook: empty text message ignored")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if h.gptClient == nil || h.notifier == nil {
			clog.Warnf("Telegram webhook: gpt client or notifier is nil")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		chatID := update.Message.Chat.ID
		allowed := false
		for _, id := range cfg.ChatIDs {
			if id == chatID {
				allowed = true
				break
			}
		}
		if !allowed {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		text := strings.TrimSpace(update.Message.Text)
		clog.Infof("Telegram webhook: incoming message chat_id=%d text_len=%d", chatID, len(text))
		if text == "/start" || text == "/help" {
			clog.Debugf("Telegram webhook: help command chat_id=%d", chatID)
			_ = h.notifier.SendMessageToChat(chatID, "Привет! Я бот Router. Пишите сообщение, и я отвечу через GPT.\nКоманды: /help")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		reply, err := h.gptClient.Reply(chatID, text)
		if err != nil {
			clog.Errorf("Telegram webhook: gpt reply failed chat_id=%d err=%v", chatID, err)
			_ = h.notifier.SendMessageToChat(chatID, "Ошибка GPT: "+err.Error())
			w.WriteHeader(http.StatusNoContent)
			return
		}
		clog.Infof("Telegram webhook: sending reply chat_id=%d reply_len=%d", chatID, len(reply))
		_ = h.notifier.SendMessageToChat(chatID, reply)
		w.WriteHeader(http.StatusNoContent)
		return
	}

	ip, replyText, err := h.notifier.HandleCallback(update.CallbackQuery.Data, update.CallbackQuery.Message.Chat.ID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if ip == "" {
		if replyText != "" {
			h.notifier.SendActionResult("ℹ️ " + replyText)
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if h.ipStore == nil {
		http.Error(w, "ip storage is disabled", http.StatusServiceUnavailable)
		return
	}
	h.ipStore.Ban(ip)
	if !h.ipStore.IsBanned(ip) || h.ipStore.LastError() != "" {
		h.notifier.SendActionResult("Не удалось сохранить блокировку. Проверьте состояние Router.")
		w.WriteHeader(http.StatusNoContent)
		return
	}
	h.notifier.SendActionResult("⛔️ Banned from Telegram action\nip: " + ip)
	w.WriteHeader(http.StatusNoContent)
}

// NotificationsData returns telegram settings.
func (h *Handler) NotificationsData(w http.ResponseWriter, r *http.Request) {
	h.basicAuth(func(w http.ResponseWriter, r *http.Request) {
		if h.notifyStore == nil {
			http.Error(w, "notification storage is disabled", http.StatusServiceUnavailable)
			return
		}
		writeJSON(w, h.notificationData())
	}).ServeHTTP(w, r)
}

// SaveNotificationsConfig updates telegram notification settings.
func (h *Handler) SaveNotificationsConfig(w http.ResponseWriter, r *http.Request) {
	h.basicAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "Invalid form", http.StatusBadRequest)
			return
		}
		if h.notifyStore == nil {
			http.Error(w, "notification storage is disabled", http.StatusServiceUnavailable)
			return
		}
		events := map[string]bool{}
		for _, k := range []string{"unknown_host", "suspicious_probe", "blocked_ip_hit", "auto_ban", "manual_ban", "manual_unban", "manual_remove", "backup_success", "backup_failure", "test", "disk_usage", "service_unavailable", "security_changes"} {
			events[k] = r.FormValue("event_"+k) == "on"
		}
		quietStart, _ := strconv.Atoi(r.FormValue("quietStart"))
		previous := h.notifyStore.Get()
		paths := previous.DiskPaths
		if r.PostForm.Has("diskPaths") {
			var err error
			paths, err = storage.ParseDiskPaths(r.FormValue("diskPaths"))
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
		}
		warning, critical, reminder := previous.DiskWarning, previous.DiskCritical, previous.DiskReminderHours
		for key, dst := range map[string]*int{"diskWarning": &warning, "diskCritical": &critical, "diskReminderHours": &reminder} {
			if value := r.FormValue(key); value != "" {
				parsed, err := strconv.Atoi(value)
				if err != nil {
					http.Error(w, "Пороги дисков должны быть целыми числами", http.StatusBadRequest)
					return
				}
				*dst = parsed
			}
		}
		if warning < 50 || warning > 98 || critical <= warning || critical > 100 || reminder < 1 || reminder > 168 {
			http.Error(w, "Проверьте пороги: предупреждение 50–98%, критический выше предупреждения и до 100%, повтор 1–168 часов", http.StatusBadRequest)
			return
		}
		quietEnd, _ := strconv.Atoi(r.FormValue("quietEnd"))
		chatIDs := []int64{}
		for _, part := range strings.Split(r.FormValue("chatIds"), ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			id, err := strconv.ParseInt(part, 10, 64)
			if err != nil || id == 0 {
				http.Error(w, "ID чатов должны быть ненулевыми целыми числами через запятую", http.StatusBadRequest)
				return
			}
			chatIDs = append(chatIDs, id)
		}
		if quietStart < 0 || quietStart > 23 || quietEnd < 0 || quietEnd > 23 {
			http.Error(w, "Часы должны быть от 0 до 23", http.StatusBadRequest)
			return
		}
		if r.FormValue("enabled") == "on" && (strings.TrimSpace(r.FormValue("token")) == "" || len(chatIDs)+len(previous.KnownChatIDs) == 0) {
			http.Error(w, "Для отправки уведомлений укажите токен бота и получателя", http.StatusBadRequest)
			return
		}
		secret := strings.TrimSpace(r.FormValue("webhookSecret"))
		if secret == "" {
			secret = notify.GenerateWebhookSecret()
		}

		cfg := storage.NotificationConfig{
			Enabled:           r.FormValue("enabled") == "on",
			Token:             strings.TrimSpace(r.FormValue("token")),
			ChatIDs:           chatIDs,
			KnownChatIDs:      previous.KnownChatIDs,
			DiskWarning:       warning,
			DiskCritical:      critical,
			DiskReminderHours: reminder,
			DiskPaths:         paths,
			Events:            events,
			QuietHoursOn:      r.FormValue("quietEnabled") == "on",
			QuietHoursStart:   quietStart,
			QuietHoursEnd:     quietEnd,
			WebhookSecret:     secret,
			WebhookURL:        strings.TrimSpace(r.FormValue("webhookUrl")),
		}
		if err := h.notifyStore.Update(cfg); err != nil {
			http.Error(w, "Не удалось сохранить настройки на диск. Изменения не применены.", http.StatusInternalServerError)
			return
		}

		webhookWarning := ""
		if cfg.Token != "" {
			proto := strings.TrimSpace(r.Header.Get("X-Forwarded-Proto"))
			if proto == "" {
				if r.TLS != nil {
					proto = "https"
				} else {
					proto = "http"
				}
			}
			webhookURL := strings.TrimSpace(cfg.WebhookURL)
			if webhookURL == "" {
				webhookURL = proto + "://" + r.Host + "/telegram/webhook"
			}
			if !strings.HasPrefix(strings.ToLower(webhookURL), "https://") {
				webhookWarning = "Настройки сохранены. Входящие команды бота недоступны без публичного HTTPS-адреса webhook. Исходящие уведомления работают без него."
				clog.Warnf("Notifications config: skip setWebhook because URL is not HTTPS: %s", webhookURL)
			} else if h.notifier != nil {
				clog.Infof("Notifications config: setting telegram webhook url=%s", webhookURL)
				if err := h.notifier.EnsureWebhook(cfg, webhookURL); err != nil {
					clog.Errorf("Notifications config: set webhook failed: %v", err)
					webhookWarning = "Настройки сохранены, но не удалось подключить входящие команды Telegram. Проверьте webhook и отправьте тестовое сообщение."
				} else {
					clog.Infof("Notifications config: telegram webhook set successfully")
				}
			}
		}

		data := h.notificationData()
		data["warning"] = webhookWarning
		writeJSON(w, data)
	}).ServeHTTP(w, r)
}

// TestNotification sends a test telegram message.
func (h *Handler) TestNotification(w http.ResponseWriter, r *http.Request) {
	h.basicAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if h.notifier == nil {
			http.Error(w, "notifier is disabled", http.StatusServiceUnavailable)
			return
		}
		var err error
		if r.FormValue("kind") == "disk" && h.stats != nil {
			err = h.notifier.TestDiskMessage(h.stats.LatestDisks())
		} else {
			err = h.notifier.TestMessage()
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}).ServeHTTP(w, r)
}

// SettingsData returns GPT settings.
func (h *Handler) SettingsData(w http.ResponseWriter, r *http.Request) {
	h.basicAuth(func(w http.ResponseWriter, r *http.Request) {
		if h.gptStore == nil {
			http.Error(w, "gpt storage is disabled", http.StatusServiceUnavailable)
			return
		}
		cfg := h.gptStore.Get()
		writeJSON(w, map[string]interface{}{"config": cfg})
	}).ServeHTTP(w, r)
}

// SaveSettingsConfig updates GPT settings.
func (h *Handler) SaveSettingsConfig(w http.ResponseWriter, r *http.Request) {
	h.basicAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if h.gptStore == nil {
			http.Error(w, "gpt storage is disabled", http.StatusServiceUnavailable)
			return
		}

		maxLogLines, _ := strconv.Atoi(r.FormValue("maxLogLines"))
		onlyChatIDs := []int64{}
		for _, part := range strings.Split(r.FormValue("onlyChatIds"), ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			id, err := strconv.ParseInt(part, 10, 64)
			if err == nil {
				onlyChatIDs = append(onlyChatIDs, id)
			}
		}

		cfg := storage.GPTConfig{
			Enabled:      r.FormValue("enabled") == "on",
			APIKey:       strings.TrimSpace(r.FormValue("apiKey")),
			Model:        strings.TrimSpace(r.FormValue("model")),
			SystemPrompt: r.FormValue("systemPrompt"),
			MaxLogLines:  maxLogLines,
			OnlyChatIDs:  onlyChatIDs,
		}
		if err := h.gptStore.Update(cfg); err != nil {
			http.Error(w, "Не удалось сохранить настройки GPT", http.StatusInternalServerError)
			return
		}

		writeJSON(w, map[string]interface{}{"config": h.gptStore.Get()})
	}).ServeHTTP(w, r)
}

// Login serves and handles login form.
func (h *Handler) Login(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	passwordAllowed := localPasswordLogin(r) || h.adminStore != nil && h.adminStore.PublicPasswordLogin() && h.passkeys.available(r) && secureRequest(r)
	if r.Method == http.MethodGet {
		if h.isAuthenticated(r) {
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if err := h.templates["login"].Execute(w, struct{ Password, Passkey bool }{passwordAllowed, h.passkeys.available(r)}); err != nil {
			clog.Errorf("login page: %v", err)
		}
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !passwordAllowed {
		http.Error(w, "Вход по паролю доступен только напрямую через локальную панель", http.StatusForbidden)
		return
	}
	if h.adminStore == nil {
		http.Error(w, "admin storage is disabled", http.StatusServiceUnavailable)
		return
	}
	if !protectMutation(w, r) {
		return
	}
	if !h.auth.credentialsMu.TryLock() {
		w.Header().Set("Retry-After", "1")
		http.Error(w, "Повторите вход через секунду", http.StatusTooManyRequests)
		return
	}
	defer h.auth.credentialsMu.Unlock()
	clientIP := clientIPFromRequest(r)
	if retryAfter, blocked := h.checkLoginBlocked(clientIP); blocked {
		w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter.Seconds())))
		http.Error(w, "Too many failed login attempts. Try later.", http.StatusTooManyRequests)
		return
	}
	username := strings.TrimSpace(r.FormValue("username"))
	password := r.FormValue("password")
	if !h.adminStore.Verify(username, password) {
		h.registerLoginFailure(clientIP)
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	h.clearLoginFailures(clientIP)
	if !h.issueSession(w, r) {
		http.Error(w, "Не удалось создать сессию", http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// Logout deletes active session.
func (h *Handler) Logout(w http.ResponseWriter, r *http.Request) {
	h.basicAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		cookie, _ := r.Cookie("router_session")
		if cookie != nil {
			h.invalidateSession(cookie.Value)
		}
		http.SetCookie(w, &http.Cookie{Name: "router_session", Value: "", Path: "/", HttpOnly: true, Secure: secureRequest(r), SameSite: http.SameSiteStrictMode, MaxAge: -1})
		w.WriteHeader(http.StatusNoContent)
	}).ServeHTTP(w, r)
}

// Account serves account settings page.
func (h *Handler) Account(w http.ResponseWriter, r *http.Request) {
	h.serveStaticAuth("internal/panel/static/account.html").ServeHTTP(w, r)
}

// AccountData returns current account settings.
func (h *Handler) AccountData(w http.ResponseWriter, r *http.Request) {
	h.basicAuth(func(w http.ResponseWriter, r *http.Request) {
		if h.adminStore == nil {
			http.Error(w, "admin storage is disabled", http.StatusServiceUnavailable)
			return
		}
		writeJSON(w, map[string]interface{}{"username": h.adminStore.Username(), "publicPasswordLogin": h.adminStore.PublicPasswordLogin(), "passkeyCount": len(h.adminStore.Passkeys())})
	}).ServeHTTP(w, r)
}

// SaveAccountConfig updates username/password.
func (h *Handler) SaveAccountConfig(w http.ResponseWriter, r *http.Request) {
	h.basicAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if h.adminStore == nil {
			http.Error(w, "admin storage is disabled", http.StatusServiceUnavailable)
			return
		}
		username := strings.TrimSpace(r.FormValue("username"))
		password := r.FormValue("password")
		h.auth.credentialsMu.Lock()
		defer h.auth.credentialsMu.Unlock()
		if username == "" || len(username) > 128 || len(password) < 12 || len(password) > 72 {
			http.Error(w, "Пароль должен содержать от 12 до 72 байт, логин не более 128", http.StatusBadRequest)
			return
		}
		if !h.adminStore.Update(username, password) {
			http.Error(w, "failed to update account", http.StatusInternalServerError)
			return
		}
		h.auth.sessionsMu.Lock()
		h.auth.sessions = map[string]time.Time{}
		h.auth.sessionsMu.Unlock()
		token := h.createSession()
		if token == "" {
			http.Error(w, "Войдите повторно", http.StatusServiceUnavailable)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "router_session", Value: token, Path: "/", HttpOnly: true, Secure: secureRequest(r), SameSite: http.SameSiteStrictMode, MaxAge: 86400})
		writeJSON(w, map[string]interface{}{"username": h.adminStore.Username()})
	}).ServeHTTP(w, r)
}
