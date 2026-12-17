package inventory

import (
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type Check struct {
	ID       string `json:"id"`
	Scope    string `json:"scope"`
	Level    string `json:"level"`
	Title    string `json:"title"`
	Evidence string `json:"evidence"`
	Fix      string `json:"fix"`
	Verify   string `json:"verify"`
}

// ReviewHTML summarizes a successful HTTPS HTML response. Neither header values
// nor fragments of policy sources, cookie names or cookie values leave this call.
func ReviewHTML(h http.Header) []Check {
	// This runs in the proxy path. Bound parsing work even if an upstream
	// supplies unusually large policies or many repeated fields.
	if exceedsBudget(h) {
		checks := reviewHeaders(nil)
		for i := range checks {
			checks[i].Level = "unknown"
			checks[i].Evidence = "Объём заголовков превысил лимит анализа."
			checks[i].Fix = "Проверьте размер заголовков и повторяющиеся поля на сервере."
		}
		return checks
	}
	return reviewHeaders(h)
}

func exceedsBudget(h http.Header) bool {
	budget := 64 << 10
	for _, name := range []string{"Strict-Transport-Security", "X-Content-Type-Options", "Content-Security-Policy",
		"Content-Security-Policy-Report-Only", "X-Frame-Options", "Referrer-Policy", "Set-Cookie",
		"Access-Control-Allow-Origin", "Access-Control-Allow-Credentials"} {
		for _, line := range h.Values(name) {
			budget -= len(name) + len(line) + 4
			if budget < 0 {
				return true
			}
		}
	}
	return false
}

func reviewHeaders(h http.Header) []Check {
	scripts, frames, targets := reviewCSP(h)
	return []Check{reviewHSTS(h), reviewNosniff(h), scripts, frames, reviewReferrer(h), reviewCookies(h),
		assessTarget("base-uri", targets.base), assessTarget("form-action", targets.forms),
		assessTarget("object-src", targets.objects), reviewCORS(h), reviewCookiePrefixes(h)}
}

func (c Check) result(level, evidence string) Check {
	c.Level, c.Evidence = level, evidence
	if level == "ok" {
		c.Fix = ""
	}
	return c
}

func reviewHSTS(h http.Header) Check {
	c := Check{ID: "hsts", Title: "Принудительный HTTPS (HSTS)",
		Fix:    "Проверьте HTTPS и продление сертификата. Задайте один Strict-Transport-Security с положительным max-age, увеличивая срок постепенно.",
		Verify: "В новом HTTPS-ответе проверьте единственный заголовок HSTS и срок действия в секундах."}
	values := h.Values("Strict-Transport-Security")
	if len(values) == 0 {
		return c.result("low", "Ответ не задаёт Strict-Transport-Security.")
	}
	if len(values) > 1 {
		return c.result("low", "Получено несколько заголовков HSTS. Учитывается только первый.")
	}
	var age uint64
	seen := map[string]bool{}
	for part := range strings.SplitSeq(values[0], ";") {
		if strings.TrimSpace(part) == "" {
			continue
		}
		key, value, hasValue := strings.Cut(part, "=")
		key = strings.ToLower(strings.TrimSpace(key))
		if seen[key] {
			return c.result("low", "Одна из директив HSTS указана несколько раз.")
		}
		seen[key] = true
		switch key {
		case "max-age":
			value = strings.TrimSpace(value)
			if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
				value = value[1 : len(value)-1]
			}
			n, err := strconv.ParseUint(value, 10, 64)
			if err != nil {
				return c.result("low", "Значение max-age не распознано как целое число секунд.")
			}
			age = n
		case "includesubdomains", "preload":
			if hasValue {
				return c.result("low", "Параметр HSTS, который используется как флаг, содержит значение.")
			}
		default:
			return c.result("unknown", "В HSTS есть дополнительные директивы. Проверьте синтаксис вручную.")
		}
	}
	switch {
	case !seen["max-age"]:
		return c.result("low", "В HSTS отсутствует обязательная директива max-age.")
	case age == 0:
		return c.result("low", "max-age=0 отключает политику HSTS для этого хоста.")
	case age < 86400:
		return c.result("info", "Срок HSTS меньше суток. Уточните, завершён ли пробный период.")
	default:
		return c.result("ok", "В ответе задан срок HSTS не менее суток.")
	}
}

func reviewNosniff(h http.Header) Check {
	c := Check{ID: "nosniff", Title: "Обработка типов содержимого",
		Fix:    "Проверьте MIME-типы ресурсов и задайте nosniff в X-Content-Type-Options.",
		Verify: "Сверьте X-Content-Type-Options в ответе и убедитесь, что браузер загружает стили и скрипты."}
	first, _, _ := strings.Cut(h.Get("X-Content-Type-Options"), ",")
	if strings.EqualFold(strings.TrimSpace(first), "nosniff") {
		return c.result("ok", "В X-Content-Type-Options задан nosniff.")
	}
	return c.result("low", "X-Content-Type-Options отсутствует или первое значение отличается от nosniff.")
}

func reviewCSP(h http.Header) (Check, Check, cspTargets) {
	var targets cspTargets
	scripts := Check{ID: "csp", Title: "Источники скриптов (CSP)",
		Fix:    "Ограничьте script-src в Content-Security-Policy. Для встроенных скриптов используйте хеши или новый случайный nonce на каждый ответ.",
		Verify: "Проверьте действующую политику и ошибки CSP в консоли браузера после загрузки страницы."}
	frames := Check{ID: "framing", Title: "Встраивание страницы",
		Fix:    "Если встраивание не нужно, задайте frame-ancestors 'none' в CSP. Иначе перечислите только доверенные источники.",
		Verify: "Проверьте frame-ancestors в действующей CSP и работу разрешённых встраиваний."}

	// Each policy applies independently. Only the first occurrence of a
	// directive in a single policy is effective. Report-only has no effect.
	var scriptLists, frameLists [][]string
	for _, line := range h.Values("Content-Security-Policy") {
		for policy := range strings.SplitSeq(line, ",") {
			directives := make(map[string][]string)
			for directive := range strings.SplitSeq(policy, ";") {
				parts := strings.Fields(strings.ToLower(directive))
				if len(parts) != 0 && directives[parts[0]] == nil {
					directives[parts[0]] = parts[1:]
				}
			}
			targets.add(directives)
			if list := directives["frame-ancestors"]; list != nil {
				frameLists = append(frameLists, list)
			}
			list := directives["script-src"]
			if list == nil {
				list = directives["default-src"]
			}
			if directives["script-src-elem"] != nil || directives["script-src-attr"] != nil || directives["sandbox"] != nil {
				// Additional controls need a browser-context review.
				scriptLists = append(scriptLists, nil)
			} else if list != nil {
				scriptLists = append(scriptLists, list)
			}
		}
	}
	return assessScripts(scripts, h, scriptLists), assessFrames(frames, h, frameLists), targets
}

// Syntax only. The response headers cannot establish nonce entropy or reuse.
var cspAnchor = regexp.MustCompile(`^'(nonce|sha256|sha384|sha512)-[a-z0-9+/_-]+={0,2}'$`)

func assessScripts(c Check, h http.Header, lists [][]string) Check {
	if len(lists) == 0 {
		if h.Get("Content-Security-Policy") == "" && h.Get("Content-Security-Policy-Report-Only") != "" {
			return c.result("medium", "Есть только CSP Report-Only. Она не блокирует загрузку скриптов.")
		}
		return c.result("medium", "Заголовки не задают действующую политику script-src или default-src.")
	}

	for _, list := range lists {
		var broad, inline, eval, anchored, dynamic, other bool
		for _, token := range list {
			switch token {
			case "'none'", "'self'", "'report-sample'":
			case "*", "https:", "http:", "data:", "https://*", "http://*":
				broad = true
			case "'unsafe-inline'":
				inline = true
			case "'unsafe-eval'":
				eval = true
			case "'strict-dynamic'":
				dynamic = true
			default:
				if cspAnchor.MatchString(token) {
					anchored = true
				} else {
					other = true
				}
			}
		}
		// In modern CSP a nonce/hash affects unsafe-inline and strict-dynamic
		// can neutralize broad source expressions. Avoid claiming a bypass.
		if eval || (inline && !anchored && !dynamic) || (broad && !dynamic) {
			if len(lists) == 1 {
				return c.result("medium", "CSP разрешает широкие источники, встроенные скрипты или вычисление кода из строк.")
			}
			continue
		}
		if len(list) > 0 && !other && !dynamic && !inline && !anchored {
			return c.result("ok", "Действующая CSP ограничивает скрипты собственным источником или запрещает их.")
		}
	}
	return c.result("unknown", "Сложная CSP требует проверки источников, исключений и совместного действия директив.")
}

func assessFrames(c Check, h http.Header, lists [][]string) Check {
	if len(lists) > 0 {
		// Enforced frame-ancestors takes precedence over X-Frame-Options.
		for _, list := range lists {
			if len(list) == 1 && (list[0] == "'none'" || list[0] == "'self'") {
				return c.result("ok", "CSP ограничивает встраивание собственным источником или запрещает его.")
			}
			if len(lists) == 1 {
				for _, token := range list {
					switch token {
					case "*", "http:", "https:", "https://*", "http://*":
						return c.result("low", "Директива frame-ancestors разрешает широкий круг источников.")
					}
				}
			}
		}
		return c.result("unknown", "Проверьте разрешённые источники и синтаксис frame-ancestors вручную.")
	}
	values := h.Values("X-Frame-Options")
	if len(values) == 1 {
		switch strings.ToUpper(strings.TrimSpace(values[0])) {
		case "DENY", "SAMEORIGIN":
			return c.result("ok", "Встраивание ограничено заголовком X-Frame-Options.")
		}
	}
	if len(values) > 1 {
		return c.result("unknown", "Ответ содержит несколько X-Frame-Options. Уточните итоговую политику.")
	}
	return c.result("low", "Нет действующего frame-ancestors или однозначного X-Frame-Options.")
}

func reviewReferrer(h http.Header) Check {
	c := Check{ID: "referrer", Title: "Передача адреса страницы",
		Fix:    "Задайте в Referrer-Policy значение strict-origin-when-cross-origin или более строгое.",
		Verify: "При переходе на другой сайт проверьте, что Referer не содержит путь и параметры исходной страницы."}
	// The last recognized token is used, including comma-separated fallbacks.
	var policy string
	for _, line := range h.Values("Referrer-Policy") {
		for part := range strings.SplitSeq(line, ",") {
			part = strings.ToLower(strings.TrimSpace(part))
			switch part {
			case "no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin",
				"no-referrer-when-downgrade", "unsafe-url", "origin", "origin-when-cross-origin":
				policy = part
			}
		}
	}
	switch policy {
	case "":
		return c.result("info", "Явная Referrer-Policy не распознана. Браузер может использовать политику по умолчанию.")
	case "unsafe-url", "no-referrer-when-downgrade":
		return c.result("low", "Политика допускает передачу пути и параметров адреса другим сайтам.")
	case "origin", "origin-when-cross-origin":
		return c.result("info", "Политика допускает передачу источника при переходе на HTTP.")
	default:
		return c.result("ok", "Политика ограничивает передачу адреса другим сайтам и при переходе на HTTP.")
	}
}

func reviewCookies(h http.Header) Check {
	c := Check{ID: "cookies", Title: "Атрибуты cookie",
		Fix:    "Для сеансовых cookie включите Secure и HttpOnly. Выберите SameSite с учётом сценариев входа. Для SameSite=None обязателен Secure.",
		Verify: "В браузере проверьте атрибуты cookie при входе и работу сеанса после обновления."}
	var total, insecure, readable, implicit, noneWithoutSecure, invalid int
	now := time.Now()
	for _, line := range h.Values("Set-Cookie") {
		cookie, err := http.ParseSetCookie(line)
		if err != nil {
			invalid++
			continue
		}
		if cookie.MaxAge < 0 || (cookie.MaxAge == 0 && !cookie.Expires.IsZero() && cookie.Expires.Before(now)) {
			continue
		}
		total++
		if !cookie.Secure {
			insecure++
			if cookie.SameSite == http.SameSiteNoneMode {
				noneWithoutSecure++
			}
		}
		if !cookie.HttpOnly {
			readable++
		}
		if cookie.SameSite == 0 || cookie.SameSite == http.SameSiteDefaultMode {
			implicit++
		}
	}
	if total == 0 && invalid == 0 {
		c.Fix = ""
		return c.result("unknown", "Ответ не устанавливает действующие cookie. Атрибуты сеанса не проверены.")
	}
	evidence := fmt.Sprintf("Проверено %d. Без Secure — %d, без HttpOnly — %d, без явного SameSite — %d.", total, insecure, readable, implicit)
	if invalid > 0 {
		evidence += fmt.Sprintf(" Не удалось разобрать — %d.", invalid)
	}
	switch {
	case noneWithoutSecure > 0:
		return c.result("medium", evidence+fmt.Sprintf(" SameSite=None без Secure — %d.", noneWithoutSecure))
	case insecure > 0:
		return c.result("low", evidence)
	case readable+implicit > 0:
		return c.result("info", evidence+" Уточните назначение этих cookie.")
	case invalid > 0:
		return c.result("unknown", evidence)
	default:
		return c.result("ok", evidence)
	}
}
