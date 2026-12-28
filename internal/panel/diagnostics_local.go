package panel

import (
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"router/internal/inventory"
	"router/internal/storage"
)

// Only fixed descriptions, counters and row numbers go into exported reports.
// Store errors, targets, names, credentials and paths may all contain secrets.
type localCheck = inventory.Check

type localReport struct {
	Audits    []auditGroup    `json:"audits,omitempty"`
	Review    *reviewSnapshot `json:"review,omitempty"`
	CheckedAt time.Time       `json:"checkedAt"`
	Checks    []localCheck    `json:"checks"`
}

func (h *Handler) DiagnosticsLocal(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	h.basicAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		// Check the configured listener, not a client-supplied Host header or
		// the address that happened to receive this particular connection.
		server, _ := r.Context().Value(http.ServerContextKey).(*http.Server)
		now := time.Now().UTC()
		var audits []auditGroup
		if h.hostMonitoring {
			audits = readHostHealth(now).mapGroups(h.store.All())
		}
		writeJSON(w, localReport{Audits: audits, CheckedAt: now, Review: h.reviews.snapshot(), Checks: h.localChecks(server, now)})
	}).ServeHTTP(w, r)
}

func (h *Handler) localChecks(server *http.Server, now time.Time) []localCheck {
	return []localCheck{
		panelBindCheck(server), h.passwordCheck(), h.passkeyCheck(),
		h.routeTransportCheck(), h.recipientCheck(), h.backupCheck(now), h.reputationCheck(),
	}
}

func panelBindCheck(server *http.Server) localCheck {
	c := localCheck{ID: "panel.bind", Scope: "Сервер", Title: "Адрес панели управления",
		Verify: "Проверьте адрес прослушивания после перезапуска и вход через штатный прокси."}
	var addr string
	if server != nil {
		addr = server.Addr
	}
	host, _, err := net.SplitHostPort(addr)
	ip := net.ParseIP(host)
	switch {
	case err != nil || (host != "" && ip == nil && !strings.EqualFold(host, "localhost")):
		c.Level, c.Evidence = "unknown", "Локальную привязку панели подтвердить не удалось. DNS не запрашивался."
		c.Fix = "Сверьте PANEL_ADDR с адресом, который использует прокси."
	case ip.IsLoopback() || strings.EqualFold(host, "localhost"):
		c.Level, c.Evidence = "ok", "В настройках HTTP-сервера указан локальный адрес панели."
	default:
		c.Level, c.Evidence = "high", "HTTP-панель привязана к адресу за пределами loopback или ко всем интерфейсам. Доступ извне зависит от сетевых правил."
		c.Fix = "Сохраните резервный доступ. Если прокси на этом сервере, укажите в PANEL_ADDR и маршруте панели 127.0.0.1 с текущим портом. Для отдельного прокси ограничьте доступ его адресом."
	}
	return c
}

func (h *Handler) passwordCheck() localCheck {
	c := localCheck{ID: "auth.password", Scope: "Аккаунт", Title: "Вход по паролю через интернет",
		Verify: "Оставьте текущий сеанс открытым и проверьте доступные способы входа в приватном окне на HTTPS-адресе панели."}
	switch {
	case !h.adminStore.PublicPasswordLogin():
		c.Level, c.Evidence = "ok", "Вход по паролю через интернет выключен."
	case h.passkeys == nil || !strings.HasPrefix(h.passkeys.origin, "https://"):
		c.Level, c.Evidence = "info", "Вход по паролю включён в аккаунте, но HTTPS-адрес для него не настроен."
		c.Fix = "Отключите опцию в разделе «Аккаунт» перед настройкой HTTPS, если удалённый вход по паролю не нужен."
	default:
		c.Level, c.Evidence = "medium", "Настройки разрешают вход по паролю на HTTPS-адресе панели."
		c.Fix = "Сначала проверьте вход с ключом и резервный доступ. В разделе «Аккаунт → Доступ» выключите вход по паролю через интернет и сохраните изменение."
	}
	return c
}

func (h *Handler) passkeyCheck() localCheck {
	c := localCheck{ID: "auth.passkeys", Scope: "Аккаунт", Title: "Резервный ключ доступа",
		Verify: "Проверьте каждый ключ в отдельном окне, не закрывая текущий сеанс."}
	n := len(h.adminStore.Passkeys())
	switch {
	case h.passkeys == nil:
		c.Level, c.Evidence = "info", "Вход с ключом не настроен на этом сервере."
		c.Fix = "Если нужен удалённый вход, укажите точный HTTPS-адрес панели в ROUTER_PASSKEY_ORIGIN и зарегистрируйте ключи в разделе «Аккаунт»."
	case n < 2:
		c.Level, c.Evidence = "low", fmt.Sprintf("Зарегистрировано ключей — %d. Отдельный резервный ключ отсутствует.", n)
		c.Fix = "В разделе «Аккаунт → Ключи доступа» добавьте ключи на двух независимых устройствах."
	default:
		c.Level, c.Evidence = "ok", fmt.Sprintf("Зарегистрировано ключей — %d. Доступность устройств не проверялась.", n)
	}
	return c
}

func (h *Handler) routeTransportCheck() localCheck {
	c := localCheck{ID: "routes.transport", Scope: "Маршруты", Title: "Шифрование от Router до сервисов",
		Verify: "Откройте «Маршруты → Все» без фильтров. Сверьте адреса сервисов и повторите проверку."}
	if h.store == nil {
		c.Level, c.Evidence = "unknown", "Хранилище маршрутов недоступно."
		return c
	}
	rules := h.store.All()
	if len(rules) == 0 {
		c.Level, c.Evidence = "info", "Маршруты не настроены."
		return c
	}
	var rows []string
	var remote, invalid int
	for i, rule := range rules {
		target, err := storage.ParseTarget(rule.Target)
		if err != nil {
			invalid++
		} else {
			host := strings.TrimSuffix(target.Hostname(), ".")
			if target.Scheme == "https" || strings.EqualFold(host, "localhost") || net.ParseIP(host).IsLoopback() {
				continue
			}
			remote++
		}
		if len(rows) < 8 {
			rows = append(rows, strconv.Itoa(i+1))
		}
	}
	if remote+invalid == 0 {
		c.Level, c.Evidence = "ok", fmt.Sprintf("Во всех маршрутах (%d) задан HTTPS или локальный адрес. Сертификаты сервисов не проверялись.", len(rules))
		return c
	}
	c.Level = "unknown"
	if remote > 0 {
		c.Level = "medium"
	}
	listed := strings.Join(rows, ", ")
	if omitted := remote + invalid - len(rows); omitted > 0 {
		listed += fmt.Sprintf(" и ещё %d", omitted)
	}
	c.Evidence = fmt.Sprintf("HTTP без явного локального адреса — %d. Некорректных адресов — %d. Строки для проверки в полном списке — %s. DNS не запрашивался.", remote, invalid, listed)
	c.Fix = "Исправьте адреса с ошибками. Для сервисов на том же сервере укажите адрес loopback, для удалённых используйте HTTPS или защищённый туннель."
	return c
}

func (h *Handler) recipientCheck() localCheck {
	c := localCheck{ID: "telegram.recipients", Scope: "Уведомления", Title: "Получатели Telegram",
		Verify: "Перед отправкой тестового сообщения сверьте ID чатов со списком доверенных получателей."}
	if h.notifyStore == nil {
		c.Level, c.Evidence = "unknown", "Хранилище настроек Telegram недоступно."
		return c
	}
	cfg := h.notifyStore.Get()
	switch {
	case !cfg.Enabled:
		c.Level, c.Evidence = "info", "Автоматическая отправка уведомлений отключена."
	case cfg.Token == "" || len(cfg.ChatIDs)+len(cfg.KnownChatIDs) == 0:
		c.Level, c.Evidence = "medium", "Отправка включена, но не указан токен бота или нет получателей."
		c.Fix = "В разделе «Уведомления» укажите токен и ID доверенных чатов либо отключите рассылку."
	case len(cfg.ChatIDs) == 0:
		c.Level, c.Evidence = "high", fmt.Sprintf("Явный список получателей пуст. Для рассылки Router выбирает все известные чаты (%d).", len(cfg.KnownChatIDs))
		c.Fix = "В разделе «Уведомления» укажите только доверенные ID чатов. До сверки отключите рассылку."
	default:
		c.Level, c.Evidence = "ok", fmt.Sprintf("Задан явный список получателей. Количество чатов — %d.", len(cfg.ChatIDs))
	}
	return c
}

func (h *Handler) backupCheck(now time.Time) localCheck {
	c := localCheck{ID: "backups.schedule", Scope: "Копии", Title: "Регулярность резервного копирования",
		Verify: "Сверьте даты и размеры последних архивов в разделе «Копии». Проверьте восстановление в отдельной папке."}
	if h.backupStore == nil {
		c.Level, c.Evidence = "unknown", "Хранилище заданий недоступно."
		return c
	}
	jobs, _, lastError := h.backupStore.Get()
	var enabled, incomplete, unconfirmed, stale int
	for _, job := range jobs {
		if !job.Enabled {
			continue
		}
		enabled++
		switch {
		case job.DestinationDir == "" || len(job.Sources) == 0 || job.IntervalMinutes <= 0:
			incomplete++
		case job.LastRunAt.IsZero() || job.LastRunAt.After(now):
			unconfirmed++
		// Allow one interval for a running job. Divide to avoid overflowing
		// a time.Duration when the configured interval is unusually large.
		case int64(now.Sub(job.LastRunAt)/time.Minute)/int64(job.IntervalMinutes) >= 2:
			stale++
		}
	}
	switch {
	case enabled == 0 && lastError == "":
		c.Level, c.Evidence = "info", "В Router нет активных заданий по расписанию."
		c.Fix = "Проверьте внешнее резервирование или настройте задания в разделе «Копии»."
	case lastError != "" || incomplete+stale+unconfirmed > 0:
		c.Level = "medium"
		if incomplete+stale == 0 && lastError == "" {
			c.Level = "unknown"
		}
		c.Evidence = fmt.Sprintf("Активных заданий — %d. С неполными настройками — %d. Без подтверждённой даты — %d. Без успешной копии за два интервала — %d.", enabled, incomplete, unconfirmed, stale)
		if lastError != "" {
			c.Evidence += " В журнале копирования осталась ошибка."
		}
		c.Fix = "В разделе «Копии» проверьте ошибку, пути, права и место на диске. Убедитесь, что для каждого задания прошёл успешный запуск."
	default:
		c.Level, c.Evidence = "ok", fmt.Sprintf("Для всех активных заданий (%d) есть успешный запуск за два интервала. Архивы не открывались.", enabled)
	}
	return c
}

func (h *Handler) reputationCheck() localCheck {
	c := localCheck{ID: "ip.persistence", Scope: "Сервер", Title: "Сохранение блокировок IP",
		Verify: "После очередного сохранения списка повторите проверку."}
	switch {
	case h.ipStore == nil:
		c.Level, c.Evidence = "unknown", "Хранилище блокировок недоступно."
	case h.ipStore.LastError() != "":
		c.Level, c.Evidence = "medium", "Хранилище сообщило об ошибке. Изменения блокировок могут потеряться при перезапуске."
		c.Fix = "Проверьте свободное место и права службы на каталог данных Router. Сохраните действующие блокировки перед перезапуском."
	default:
		c.Level, c.Evidence = "ok", "Хранилище не сообщает об ошибках. Пробная запись не выполнялась."
	}
	return c
}
