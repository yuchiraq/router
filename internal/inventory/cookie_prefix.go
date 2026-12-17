package inventory

import (
	"fmt"
	"net/http"
	"strings"
)

// reviewCookiePrefixes checks the attributes on HTTPS Set-Cookie fields, including
// deletion attempts. Prefix rules apply before an existing cookie can be removed.
func reviewCookiePrefixes(h http.Header) Check {
	c := Check{ID: "cookie.prefix", Title: "Префиксы cookie",
		Fix:    "Укажите Secure для всех защищённых префиксов. Для __Host- нужен явный Path=/ без Domain. Для __Http- и __Host-Http- добавьте HttpOnly.",
		Verify: "В браузере с поддержкой префикса проверьте установку и удаление cookie при входе и выходе."}
	var checked, insecure, badPath, domain, readable, ambiguous int
	for _, line := range h.Values("Set-Cookie") {
		pair, attrs, _ := strings.Cut(line, ";")
		name, _, _ := strings.Cut(pair, "=")
		name = strings.TrimSpace(name)
		if !strings.HasPrefix(name, "__") {
			continue
		}
		name = strings.ToLower(name)
		host := strings.HasPrefix(name, "__host-")
		httpOnly := strings.HasPrefix(name, "__http-") || strings.HasPrefix(name, "__host-http-")
		if !host && !httpOnly && !strings.HasPrefix(name, "__secure-") {
			continue
		}
		cookie, err := http.ParseSetCookie(pair)
		if err != nil || len(cookie.Name)+len(cookie.Value) > 4096 {
			ambiguous++
			continue
		}
		a, ok := prefixAttributes(attrs)
		if !ok {
			ambiguous++
			continue
		}
		checked++
		if !a.secure {
			insecure++
		}
		if host && a.path != "/" {
			badPath++
		}
		if host && a.domain {
			domain++
		}
		if httpOnly && !a.httpOnly {
			readable++
		}
	}
	if checked+ambiguous == 0 {
		c.Fix = ""
		return c.result("info", "В ответе нет cookie с проверяемыми префиксами.")
	}
	summary := fmt.Sprintf("Проверено %d. Без Secure — %d, без требуемого Path=/ — %d, с запрещённым Domain — %d, без требуемого HttpOnly — %d.", checked, insecure, badPath, domain, readable)
	if ambiguous > 0 {
		summary += fmt.Sprintf(" Неоднозначных заголовков — %d.", ambiguous)
	}
	if insecure+badPath+domain+readable > 0 {
		return c.result("low", summary+" Браузер с поддержкой префикса может отклонить cookie.")
	}
	if ambiguous > 0 {
		return c.result("unknown", summary)
	}
	return c.result("ok", fmt.Sprintf("Атрибуты соответствуют префиксам. Проверено %d.", checked))
}

type cookiePrefixAttrs struct {
	secure, httpOnly, domain bool
	path                     string
}

// A parsed http.Cookie loses the distinction between absent, empty and
// repeated attributes. Keep ambiguous input out of the finding counts.
func prefixAttributes(attrs string) (a cookiePrefixAttrs, ok bool) {
	for part := range strings.SplitSeq(attrs, ";") {
		key, value, assigned := strings.Cut(part, "=")
		value = strings.Trim(value, " \t")
		switch strings.ToLower(strings.Trim(key, " \t")) {
		case "secure":
			if assigned || a.secure {
				return a, false
			}
			a.secure = true
		case "httponly":
			if assigned || a.httpOnly {
				return a, false
			}
			a.httpOnly = true
		case "domain":
			if a.domain || value == "" || len(value) > 1024 {
				return a, false
			}
			a.domain = true
		case "path":
			if a.path != "" || !strings.HasPrefix(value, "/") || len(value) > 1024 {
				return a, false
			}
			a.path = value
		}
	}
	return a, true
}
