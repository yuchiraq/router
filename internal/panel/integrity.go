package panel

import (
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"

	"router/internal/inventory"
)

func releaseChecks(dependencySums string) []inventory.Check {
	info, _ := debug.ReadBuildInfo()
	return []inventory.Check{
		releaseAssetCheck("internal/panel"),
		releaseDependencyCheck(info, dependencySums),
		releasePermissionCheck(runtime.GOOS, os.Lstat),
		historyPermissionCheck(runtime.GOOS, os.Lstat),
	}
}

//go:embed static templates
var releaseFiles embed.FS

type releaseAsset struct {
	name string
	size int64
	sum  [sha256.Size]byte
}

// Cache only the build's immutable reference. Recheck installed files on every run.
var releaseManifest = sync.OnceValues(func() ([]releaseAsset, error) {
	var assets []releaseAsset
	err := fs.WalkDir(releaseFiles, ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		data, err := releaseFiles.ReadFile(name)
		if err != nil {
			return err
		}
		assets = append(assets, releaseAsset{name, int64(len(data)), sha256.Sum256(data)})
		return nil
	})
	return assets, err
})

func releaseAssetCheck(dir string) inventory.Check {
	c := inventory.Check{ID: "release.assets", Scope: "Router", Title: "Целостность файлов панели",
		Level:  "unknown",
		Fix:    "Проверьте каталог панели и права чтения службы. Восстановите static и templates из той же сборки, что и запущенный Router.",
		Verify: "Перезапустите Router после восстановления и повторите сверку SHA-256."}
	assets, err := releaseManifest()
	if err != nil || len(assets) == 0 {
		c.Evidence = "Не удалось получить список файлов из сборки Router."
		return c
	}
	// The production working directory links internal to the current release.
	// Resolve that link once, then confine reads to the panel directory.
	root, err := os.OpenRoot(dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		c.Evidence = "Не удалось открыть каталог панели."
		return c
	}
	if root != nil {
		defer root.Close()
	}
	var missing, changed, unreadable []string
	for _, file := range assets {
		if root == nil {
			missing = append(missing, file.name)
			continue
		}
		match, err := file.matches(root)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			missing = append(missing, file.name)
		case err != nil:
			unreadable = append(unreadable, file.name)
		case !match:
			changed = append(changed, file.name)
		}
	}
	if len(missing)+len(changed)+len(unreadable) == 0 {
		c.Level, c.Fix = "ok", ""
		c.Evidence = fmt.Sprintf("SHA-256 совпадает со сборкой для всех ожидаемых файлов панели (%d).", len(assets))
		return c
	}
	if len(missing)+len(changed) != 0 {
		c.Level = "high"
	}
	c.Evidence = fmt.Sprintf("Ожидалось файлов — %d.", len(assets))
	if len(missing) > 0 {
		c.Evidence += " Отсутствуют — " + strings.Join(missing, ", ") + "."
	}
	if len(changed) > 0 {
		c.Evidence += " Отличаются — " + strings.Join(changed, ", ") + "."
	}
	if len(unreadable) > 0 {
		c.Evidence += " Не удалось прочитать — " + strings.Join(unreadable, ", ") + "."
	}
	return c
}

func (a releaseAsset) matches(root *os.Root) (bool, error) {
	st, err := root.Lstat(a.name)
	if err != nil {
		return false, err
	}
	if !st.Mode().IsRegular() || st.Size() != a.size {
		return false, nil
	}
	f, err := root.Open(a.name)
	if err != nil {
		return false, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return false, err
	}
	if !opened.Mode().IsRegular() || !os.SameFile(st, opened) {
		return false, nil
	}
	// Even a file growing during inspection cannot extend the read beyond
	// the release size plus one byte. Hash the exact shipped bytes, including EOLs.
	data, err := io.ReadAll(io.LimitReader(f, a.size+1))
	if err != nil {
		return false, err
	}
	return int64(len(data)) == a.size && sha256.Sum256(data) == a.sum, nil
}

func releaseDependencyCheck(info *debug.BuildInfo, dependencySums string) inventory.Check {
	c := inventory.Check{ID: "release.dependencies", Scope: "Router", Title: "Контрольные суммы зависимостей Go",
		Level: "unknown", Evidence: "В запущенной сборке нет сведений о зависимостях.",
		Fix:    "Проверьте замены модулей и файл go.sum в исходниках релиза. Пересоберите Router с данными о модулях.",
		Verify: "Сверьте зависимости сборки с go.mod и go.sum, затем повторите проверку после обновления."}
	if info == nil || len(info.Deps) == 0 {
		return c
	}
	type module struct{ path, version string }
	expected := make(map[module]string)
	for line := range strings.SplitSeq(dependencySums, "\n") {
		fields := strings.Fields(line)
		// The separate hash of a go.mod file cannot attest the module archive.
		if len(fields) != 3 || strings.HasSuffix(fields[1], "/go.mod") || !validModuleSum(fields[2]) {
			continue
		}
		key := module{fields[0], fields[1]}
		if prev, ok := expected[key]; ok && prev != fields[2] {
			expected[key] = "" // Conflicting checksums must never pass by line order.
			continue
		}
		expected[key] = fields[2]
	}
	var matched, local, invalid, missing, changed int
	for _, dep := range info.Deps {
		if dep != nil && dep.Replace != nil {
			dep = dep.Replace
			if dep.Version == "" || dep.Version == "(devel)" {
				local++
				continue
			}
		}
		if dep == nil || dep.Path == "" || dep.Version == "" || !validModuleSum(dep.Sum) {
			invalid++
			continue
		}
		sum, ok := expected[module{dep.Path, dep.Version}]
		switch {
		case !ok:
			missing++
		case sum != dep.Sum:
			changed++
		default:
			matched++
		}
	}
	c.Evidence = fmt.Sprintf("Суммы h1 в метаданных сборки совпали со встроенным go.sum у %d из %d модулей.", matched, len(info.Deps))
	switch {
	case changed > 0:
		c.Level = "high"
	case missing+local+invalid > 0:
		c.Level = "low"
	default:
		c.Level, c.Fix = "ok", ""
		return c
	}
	c.Evidence += fmt.Sprintf(" Расхождений — %d. Нет суммы в go.sum — %d. Неполные данные сборки — %d. Локальных замен — %d.", changed, missing, invalid, local)
	return c
}

func validModuleSum(sum string) bool {
	raw, ok := strings.CutPrefix(sum, "h1:")
	if !ok || len(raw) != base64.StdEncoding.EncodedLen(sha256.Size) {
		return false
	}
	digest, err := base64.StdEncoding.Strict().DecodeString(raw)
	return err == nil && len(digest) == sha256.Size
}

// Only inspect mode bits and file types. Configuration contents, arbitrary
// directory entries, link targets and OS errors must never reach the report.
func releasePermissionCheck(goos string, lstat func(string) (fs.FileInfo, error)) inventory.Check {
	c := inventory.Check{ID: "release.permissions", Scope: "Router", Title: "Права на настройки и каталог сертификатов",
		Level: "unknown", Fix: "Проверьте владельца и тип объектов. Для файлов настроек задайте режим 0600, для каталога certs — 0700.",
		Verify: "Убедитесь, что служба Router имеет доступ к данным, и повторите проверку прав."}
	if goos != "linux" {
		c.Evidence = "Автоматическая проверка прав доступна только в Linux."
		c.Fix = "Проверьте права на настройки и каталог сертификатов средствами операционной системы."
		return c
	}
	var checked int
	var broad, unknown, absent []string
	for _, name := range []string{"admin.json", "gpt.json", "notifications.json", "rules.json", "ip_reputation.json", "backup_config.json", "certs"} {
		st, err := lstat(name)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			absent = append(absent, name)
		case err != nil || (name == "certs" && !st.IsDir()) || (name != "certs" && !st.Mode().IsRegular()):
			unknown = append(unknown, name)
		default:
			checked++
			if mode := st.Mode().Perm(); mode&0077 != 0 {
				broad = append(broad, fmt.Sprintf("%s (%04o)", name, mode))
			}
		}
	}
	c.Evidence = fmt.Sprintf("Проверено объектов — %d.", checked)
	if len(absent) > 0 {
		c.Evidence += " Отсутствуют — " + strings.Join(absent, ", ") + "."
	}
	if len(unknown) > 0 {
		c.Evidence += " Недоступны или имеют другой тип — " + strings.Join(unknown, ", ") + "."
	}
	if len(broad) > 0 {
		c.Level = "medium"
		c.Evidence += " Есть права группы или других пользователей — " + strings.Join(broad, ", ") + "."
	} else if checked > 0 && len(unknown) == 0 {
		c.Level, c.Fix = "ok", ""
		c.Evidence += " У проверенных объектов права группы и других пользователей отключены."
		// Some stores are created on first save. A missing file should not
		// make the history report a previously overbroad mode as fixed.
		if len(absent) > 0 {
			c.Level = "info"
			c.Fix = "Уточните, нужны ли отсутствующие настройки. Повторите проверку после их первого сохранения."
		}
	}
	return c
}

// Match the fixed paths in history.Open and reviewMonitor. Inspect only file
// types and mode bits, never read the database, follow links or list the directory.
func historyPermissionCheck(goos string, lstat func(string) (fs.FileInfo, error)) inventory.Check {
	c := inventory.Check{ID: "history.permissions", Scope: "Router", Title: "Права на файлы истории Router",
		Level:  "unknown",
		Fix:    "Проверьте владельца и тип объектов. Для каталога history ожидается режим 0700, для базы, служебных файлов SQLite и diagnostics-history.json — 0600.",
		Verify: "Убедитесь, что история доступна службе Router. Повторите самопроверку после сохранения сводки."}
	if goos != "linux" {
		c.Evidence = "Автоматическая проверка прав доступна только в Linux."
		c.Fix = "Проверьте права на каталог истории, файлы SQLite и сводки средствами операционной системы."
		return c
	}

	var checked, absent, unknown, broad, other []string
	inspect := func(name string, want fs.FileMode, optional bool) bool {
		st, err := lstat(name)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			if !optional {
				absent = append(absent, name)
			}
			return false
		case err != nil || st == nil || st.Mode().Type() != want.Type():
			unknown = append(unknown, name)
			return false
		}
		mode := st.Mode()
		switch {
		case mode.Perm()&0077 != 0:
			broad = append(broad, fmt.Sprintf("%s (%04o)", name, mode.Perm()))
		case mode != want:
			other = append(other, fmt.Sprintf("%s (%s)", name, mode))
		default:
			checked = append(checked, name)
		}
		return true
	}
	const db = "history/router.sqlite"
	var foundDB bool
	// Lstat does not protect intermediate path components. Never descend into
	// a missing, inaccessible or linked history directory.
	if inspect("history", fs.ModeDir|0700, false) {
		foundDB = inspect(db, 0600, false)
		for _, suffix := range []string{"-wal", "-shm", "-journal"} {
			inspect(db+suffix, 0600, true)
		}
	}
	// saveReviewHistory creates the summary only after collecting the checks.
	inspect("diagnostics-history.json", 0600, false)

	var notes []string
	if len(checked) > 0 {
		notes = append(notes, "Ожидаемые тип и права — "+strings.Join(checked, ", ")+".")
	}
	if len(absent) > 0 {
		notes = append(notes, "Отсутствуют — "+strings.Join(absent, ", ")+".")
	}
	if len(unknown) > 0 {
		notes = append(notes, "Недоступны или имеют другой тип — "+strings.Join(unknown, ", ")+".")
	}
	if len(other) > 0 {
		notes = append(notes, "Нестандартный режим — "+strings.Join(other, ", ")+".")
	}
	if len(broad) > 0 {
		notes = append(notes, "Есть права группы или других пользователей — "+strings.Join(broad, ", ")+".")
	}
	c.Evidence = strings.Join(notes, " ")
	switch {
	case len(broad) > 0:
		c.Level = "medium"
	case len(other) > 0:
		c.Level = "low"
	case !foundDB || len(unknown) > 0:
		c.Level = "unknown"
	case len(absent) > 0:
		c.Level = "info"
		c.Fix = "Сводка появляется после первой самопроверки. Если файл по-прежнему отсутствует, проверьте доступ службы на запись."
	default:
		c.Level, c.Fix = "ok", ""
	}
	return c
}
