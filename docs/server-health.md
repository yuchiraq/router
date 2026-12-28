# Локальные проверки Router

Модули рассчитаны на Ubuntu 24.04, systemd и установленную панель Router.
Основной [снимок защиты](diagnostics.md#снимок-для-панели-на-ubuntu) настраивается
отдельно. Для новой установки укажите пользователя панели вместо yc_162
в юнитах, группе и пути GOMODCACHE. Не запускайте веб-панель от root.

| Модуль | Период | Результат |
| --- | --- | --- |
| router-local-audit | минута | Хэши локального состояния и сводки доступных отчётов |
| router-advisories | ежедневно | Публичные базы и сопоставление USN с пакетами dpkg на Ubuntu Noble |
| router-go-health | каждые 6 часов | Зависимости зарегистрированных проектов, включая стандартную библиотеку |
| lynis.timer | ежедневно | Выбранные группы настроек Linux |

Внешние базы загружаются целиком по фиксированным адресам.
Используются [Go VulnDB](https://go.dev/security/vuln/database), [Ubuntu OVAL](https://ubuntu.com/security/oval),
[CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
и [ежедневные данные EPSS](https://www.first.org/epss/data).
Проверка проектов работает без сети. Требуются локальный кэш зависимостей,
Go в `/usr/local/bin/go`, [govulncheck](https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck)
в `/usr/local/bin/govulncheck`, системный Python 3 и python3-apt.
Проверенная версия утилиты govulncheck — v1.11.0.

## Реестр

Файл `/etc/router/go-health.json` и его каталог принадлежат root. Запись разрешена
только владельцу. Для каждой записи нужно указать хотя бы одно из полей source и binary.
Используйте доверенные абсолютные пути к соответствующим рабочей сборке исходникам
с go.mod и бинарнику. При смене каталогов релизов обновляйте реестр.

```json
{"projects":[{"id":"router","name":"Router","source":"/srv/releases/router/src","binary":"/opt/router/current/router"}]}
```

В `/etc/router/go-routes.json` задаются необязательные соответствия для режима «Авто».
Ключ содержит протокол, имя или IP и порт. Сопоставление точное, без DNS.

```json
{"http://localhost:8162":"router"}
```

## Установка

После подготовки реестра и утилит из доверенного релиза выполните команды в Bash.

```sh
sudo install -d -m 0755 /usr/local/lib/router-protection
for name in advisories go-health local-audit; do
  sudo install -m 0644 "deploy/router-$name.py" "/usr/local/lib/router-protection/$name.py"
  sudo install -m 0644 "deploy/router-$name.service" "deploy/router-$name.timer" /etc/systemd/system/
done
sudo systemctl daemon-reload
sudo systemctl start router-advisories.service
sudo systemctl start router-go-health.service router-local-audit.service
sudo systemctl enable --now router-advisories.timer router-go-health.timer router-local-audit.timer
```

Для Lynis используется штатный пакет Ubuntu и ограничивающая настройка
`deploy/lynis-router.conf` в `/etc/systemd/system/lynis.service.d/router.conf`.
Установите её до первого запуска службы. Используются только группы ssh,
file_permissions, firewalls и boot_services. Показатель hardening_index
характеризует этот набор проверок. Результат доступен локально в
`/var/lib/router-lynis/lynis-report.dat`, резервный источник — `/var/log/lynis-report.dat`.

При наличии готовых отчётов локальная служба автоматически читает
`/var/lib/router-audit/ssh-audit.json` и `/var/lib/router-audit/testssl.json`
(до 4 МиБ каждый). Поддерживаются JSON SSH Audit и обычный или вложенный
JSON testssl.sh. Сырые баннеры и параметры команд не публикуются.
Без файлов показывается отсутствие данных. Служба не выполняет сетевые пробы.
