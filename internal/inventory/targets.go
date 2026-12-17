package inventory

import (
	"net/http"
	"strings"
)

// Collect only effective directives while parsing a policy for script and frame checks.
// Unlike object-src, base-uri and form-action never inherit default-src.
type cspTargets struct {
	base, forms, objects [][]string
}

func (t *cspTargets) add(d map[string][]string) {
	if list, ok := d["base-uri"]; ok {
		t.base = append(t.base, list)
	}
	if list, ok := d["form-action"]; ok {
		t.forms = append(t.forms, list)
	}
	list, ok := d["object-src"]
	if !ok {
		list, ok = d["default-src"]
	}
	if ok {
		t.objects = append(t.objects, list)
	}
}

func assessTarget(name string, lists [][]string) Check {
	var c Check
	switch name {
	case "base-uri":
		c = Check{ID: "csp.base", Title: "Базовый адрес страницы (CSP)",
			Fix:    "Если элемент base не нужен, задайте base-uri 'none'. Для базового адреса своего сайта подойдёт base-uri 'self'.",
			Verify: "Проверьте действующую CSP и открытие относительных ссылок на сайте."}
	case "form-action":
		c = Check{ID: "csp.forms", Title: "Адреса отправки форм (CSP)",
			Fix:    "Ограничьте form-action своим сайтом или перечислите согласованные адреса получателей форм.",
			Verify: "Убедитесь, что все штатные формы и вход через внешнего провайдера продолжают работать."}
	case "object-src":
		c = Check{ID: "csp.objects", Title: "Загрузка встроенных объектов (CSP)",
			Fix:    "Если object и embed не используются, задайте object-src 'none'. В остальных случаях ограничьте разрешённые источники.",
			Verify: "Сверьте object-src или резервную default-src с источниками встроенных объектов на странице."}
	}
	if len(lists) == 0 {
		return c.result("info", "В полученных заголовках CSP нет ограничения для "+name+". Содержимое страницы не анализировалось.")
	}
	// Multiple enforced policies intersect. A strict policy is sufficient.
	// Avoid claiming broad permissions when another policy may narrow them.
	for _, list := range lists {
		if len(list) == 1 && (list[0] == "'none'" || list[0] == "'self'") {
			return c.result("ok", "Действующая CSP ограничивает "+name+" своим источником или полностью запрещает внешние адреса.")
		}
		if len(lists) == 1 {
			for _, value := range list {
				switch value {
				case "*", "https:", "http:", "https://*", "http://*":
					return c.result("low", "Для "+name+" разрешён широкий круг источников. Уточните, нужен ли такой доступ.")
				}
			}
		}
	}
	return c.result("unknown", "Сверьте список разрешённых источников "+name+" и совместное действие политик вручную.")
}

// One observed response cannot prove reflection, the sensitivity of a page,
// or the policy used for another request Origin. Do not retain origin strings.
func reviewCORS(h http.Header) Check {
	c := Check{ID: "cors", Title: "Доступ с других сайтов (CORS)",
		Fix:    "Для закрытых ответов задайте явный список доверенных источников. При динамическом выборе источника учитывайте Vary с полем Origin.",
		Verify: "Сверьте Access-Control-Allow-Origin и Access-Control-Allow-Credentials в ответах приложения с правилами доступа."}
	origins, credentials := h.Values("Access-Control-Allow-Origin"), h.Values("Access-Control-Allow-Credentials")
	if len(origins) == 0 {
		c.Fix = ""
		return c.result("info", "В этом ответе нет Access-Control-Allow-Origin. Правила для запросов с другим Origin неизвестны.")
	}
	if len(origins) != 1 || strings.Contains(origins[0], ",") || strings.TrimSpace(origins[0]) == "" {
		return c.result("low", "Access-Control-Allow-Origin пуст или содержит несколько значений. Браузеру нужен один источник или допустимый шаблон.")
	}
	withCredentials := len(credentials) == 1 && strings.TrimSpace(credentials[0]) == "true"
	if len(credentials) > 0 && !withCredentials {
		return c.result("low", "Access-Control-Allow-Credentials повторяется или отличается от true. Если доступ с учётными данными не нужен, уберите заголовок.")
	}
	switch strings.TrimSpace(origins[0]) {
	case "null":
		if withCredentials {
			return c.result("medium", "В ответе разрешено сочетание источника null и учётных данных. Проверьте доступ к персонализированным ответам.")
		}
		return c.result("low", "Указан источник null. Такое значение могут иметь разные изолированные документы.")
	case "*":
		if withCredentials {
			return c.result("low", "Звёздочка несовместима с чтением ответа в режиме с учётными данными. Браузер заблокирует такое чтение.")
		}
		return c.result("info", "В ответе задано разрешение для всех источников без учётных данных. Проверьте, что ресурс публичный.")
	default:
		if withCredentials {
			return c.result("info", "Указан конкретный источник и разрешены учётные данные. Сверьте его со списком доверенных сайтов.")
		}
		return c.result("info", "Указано одно значение источника. По одному ответу нельзя проверить правила выбора Origin.")
	}
}
