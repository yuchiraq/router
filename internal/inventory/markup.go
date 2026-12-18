package inventory

import (
	"bytes"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"golang.org/x/net/html"
)

const MarkupLimit = 4096

var wpGenerator = regexp.MustCompile(`(?i)^wordpress[ \t\r\n\f]+[0-9]+(\.[0-9]+)+([-+][a-z0-9.-]+)?$`)

// ReviewMarkup summarizes only complete tags in the existing health sample.
// The prefix cannot establish absence or remediation. Emit coverage plus
// positive observations only. Never return markup, URLs or attribute values.
func ReviewMarkup(prefix []byte) []Check {
	prefix = prefix[:min(len(prefix), MarkupLimit)]
	sample := Check{ID: "markup.sample", Title: "Разметка главной страницы",
		Verify: "Сверьте исходный HTML главной страницы с шаблоном сайта и итоговой страницей в браузере."}
	var hasTags, inForm, getForm, passwordGET, httpForm, httpResource, wpVersion bool
	var templates, disabledFieldsets int
	z := html.NewTokenizer(bytes.NewReader(prefix))
	for typ := z.Next(); typ != html.ErrorToken; typ = z.Next() {
		if typ != html.StartTagToken && typ != html.SelfClosingTagToken && typ != html.EndTagToken {
			continue
		}
		tag := z.Token()
		if tag.Data == "template" {
			if typ == html.EndTagToken {
				templates = max(templates-1, 0)
			} else {
				templates++
			}
			continue
		}
		if templates != 0 {
			continue
		}
		if typ == html.EndTagToken {
			switch tag.Data {
			case "form":
				inForm, getForm = false, false
			case "fieldset":
				disabledFieldsets = max(disabledFieldsets-1, 0)
			}
			continue
		}
		hasTags = true
		attr := func(key string) (string, bool) {
			for _, a := range tag.Attr {
				if a.Key == key {
					return a.Val, true
				}
			}
			return "", false
		}
		value := func(key string) string {
			v, _ := attr(key)
			return v
		}
		switch tag.Data {
		case "fieldset":
			if _, disabled := attr("disabled"); disabled || disabledFieldsets != 0 {
				disabledFieldsets++
			}
		case "form":
			if inForm {
				// Don't infer a method from malformed nested forms.
				getForm = false
				continue
			}
			inForm = true
			method := value("method")
			getForm = method == "" || strings.EqualFold(method, "get")
			if !strings.EqualFold(method, "dialog") && absoluteHTTP(value("action")) {
				httpForm = true
			}
		case "input":
			// A form attribute can associate the field with a different
			// form elsewhere, including beyond the end of our sample.
			_, explicit := attr("form")
			_, disabled := attr("disabled")
			if getForm && !explicit && !disabled && disabledFieldsets == 0 &&
				strings.EqualFold(value("type"), "password") && value("name") != "" {
				passwordGET = true
			}
		case "script":
			httpResource = httpResource || absoluteHTTP(value("src"))
		case "link":
			for rel := range strings.FieldsSeq(value("rel")) {
				if strings.EqualFold(rel, "stylesheet") && absoluteHTTP(value("href")) {
					httpResource = true
					break
				}
			}
		case "meta":
			if strings.EqualFold(value("name"), "generator") && wpGenerator.MatchString(strings.TrimSpace(value("content"))) {
				wpVersion = true
			}
		}
	}
	if !hasTags {
		sample.Fix = "Проверьте кодировку и наличие HTML в ответе сервиса на запрос главной страницы."
		return []Check{sample.result("unknown", fmt.Sprintf("В пределах первых %d байт не удалось прочитать разметку.", MarkupLimit))}
	}
	checks := []Check{sample.result("info", fmt.Sprintf("Разобрано только начало HTML (до %d байт). Проверены формы, ссылки на скрипты и стили, метатег generator. JavaScript не выполнялся.", MarkupLimit))}
	if passwordGET {
		checks = append(checks, Check{ID: "markup.password-get", Level: "medium", Title: "Поле пароля в форме GET",
			Evidence: "В форме с явным или стандартным методом GET есть именованное поле пароля. При обычной отправке пароль может попасть в адрес страницы.",
			Fix:      "Задайте форме method=post и адрес HTTPS. Проверьте, что кнопки и обработчики не меняют метод на GET.",
			Verify:   "На тестовых данных убедитесь, что браузер отправляет POST без пароля в URL."})
	}
	if httpForm {
		checks = append(checks, Check{ID: "markup.http-form", Level: "medium", Title: "Адрес формы с HTTP",
			Evidence: "В атрибуте action формы указан абсолютный адрес HTTP. Router не отправлял форму.",
			Fix:      "Замените адрес обработчика на HTTPS или укажите относительный путь на защищённом сайте.",
			Verify:   "Проверьте итоговый адрес обработчика в браузере, включая перенаправления."})
	}
	if httpResource {
		checks = append(checks, Check{ID: "markup.http-resource", Level: "low", Title: "Скрипты или стили по HTTP",
			Evidence: "В разметке скрипта или таблицы стилей есть адрес HTTP. Фактическая загрузка ресурса не проверялась.",
			Fix:      "Переведите ссылки на HTTPS или разместите ресурсы на своём защищённом сайте.",
			Verify:   "Проверьте в браузере загрузку скриптов и стилей и отсутствие предупреждений о смешанном содержимом."})
	}
	if wpVersion {
		checks = append(checks, Check{ID: "markup.wp-generator", Level: "info", Title: "Версия WordPress в разметке",
			Evidence: "Метатег generator указывает версию WordPress. По этой записи нельзя подтвердить установленную версию или наличие уязвимости.",
			Fix:      "Сверьте версию и обновления в панели WordPress. Если номер сборки в HTML не нужен, уберите его из шаблона.",
			Verify:   "Сверьте метатег generator в новом ответе после обновления кэша сайта."})
	}
	return checks
}

func absoluteHTTP(raw string) bool {
	u, err := url.Parse(strings.Trim(raw, " \t\r\n\f"))
	return err == nil && u.Scheme == "http" && u.Hostname() != ""
}
