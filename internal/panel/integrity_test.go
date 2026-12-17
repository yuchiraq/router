package panel

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
	"testing/fstest"
)

func TestReleaseChecksInstalledFiles(t *testing.T) {
	t.Chdir(t.TempDir())
	const dir = "internal/panel"
	if err := os.CopyFS(dir, releaseFiles); err != nil {
		t.Fatal(err)
	}
	checks := releaseChecks("")
	want := []string{"release.assets", "release.dependencies", "release.permissions", "history.permissions"}
	if len(checks) != len(want) || checks[0].Level != "ok" {
		t.Fatal(checks)
	}
	for i, c := range checks {
		if c.ID != want[i] || c.Scope == "" || c.Title == "" || c.Evidence == "" || c.Verify == "" || c.Level != "ok" && c.Fix == "" {
			t.Fatalf("incomplete check %+v", c)
		}
	}
	// Change a single byte without changing the size. Neither the successful
	// comparison above nor the list of failures below should be cached.
	const js = "static/login.js"
	data, err := releaseFiles.ReadFile(js)
	if err != nil {
		t.Fatal(err)
	}
	data[0] ^= 1
	if err := os.WriteFile(filepath.Join(dir, js), data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "templates/layout.html")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "static/icons/private-name.svg"), []byte("private-data"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "static/icons/play.svg"), []byte(strings.Repeat("private-content", 10000)), 0600); err != nil {
		t.Fatal(err)
	}
	c := releaseAssetCheck(dir)
	if c.Level != "high" || c.Fix == "" || !strings.Contains(c.Evidence, "Отсутствуют — templates/layout.html") ||
		!strings.Contains(c.Evidence, js) || !strings.Contains(c.Evidence, "static/icons/play.svg") || strings.Contains(fmt.Sprint(c), "private-") {
		t.Fatal(c)
	}
	if c := releaseAssetCheck("private-missing-root"); c.Level != "high" || !strings.Contains(c.Evidence, js) ||
		len(c.Evidence) > 4096 || strings.Contains(fmt.Sprint(c), "private-") {
		t.Fatal(c)
	}
}

func TestReleaseAssetsResolveInstallationLink(t *testing.T) {
	tmp := t.TempDir()
	src := filepath.Join(tmp, "current", "internal")
	if err := os.CopyFS(filepath.Join(src, "panel"), releaseFiles); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(tmp, "internal")
	if err := os.Symlink(src, link); err != nil {
		t.Skipf("directory symlinks unavailable: %v", err)
	}
	dir := filepath.Join(link, "panel")
	if c := releaseAssetCheck(dir); c.Level != "ok" {
		t.Fatal(c)
	}
	// Even a link to identical content outside the panel is not a release file.
	file := filepath.Join(dir, "templates/index.html")
	target := filepath.Join(tmp, "private-target")
	if err := os.Rename(file, target); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, file); err != nil {
		t.Fatal(err)
	}
	if c := releaseAssetCheck(dir); c.Level != "high" || !strings.Contains(c.Evidence, "templates/index.html") || strings.Contains(fmt.Sprint(c), "private-") {
		t.Fatal(c)
	}
}

func TestReleaseDependencies(t *testing.T) {
	sum := sha256.Sum256([]byte("module"))
	valid := "h1:" + base64.StdEncoding.EncodeToString(sum[:])
	sum = sha256.Sum256([]byte("other"))
	other := "h1:" + base64.StdEncoding.EncodeToString(sum[:])
	sums := strings.Join([]string{
		"private-name v1.0.0 " + valid,
		"private-name v1.0.0/go.mod " + other,
		"private-name v1.0.1 " + other,
		"private-remote v1.0.1 " + valid,
		"private-other v1.0.0/go.mod " + valid,
		"private-invalid v1.0.0 h1:c2hvcnQ=",
	}, "\r\n")
	for _, info := range []*debug.BuildInfo{nil, {}} {
		if c := releaseDependencyCheck(info, sums); c.Level != "unknown" || c.Fix == "" {
			t.Fatal(c)
		}
	}
	info := &debug.BuildInfo{Deps: []*debug.Module{
		{Path: "private-name", Version: "v1.0.0", Sum: valid},
		{Path: "private-old", Replace: &debug.Module{Path: "private-remote", Version: "v1.0.1", Sum: valid}},
	}}
	if c := releaseDependencyCheck(info, sums); c.Level != "ok" || c.Fix != "" || strings.Contains(fmt.Sprint(c), "private-") {
		t.Fatal(c)
	}
	if c := releaseDependencyCheck(info, sums+"\nprivate-name v1.0.0 "+other); c.Level != "high" {
		t.Fatal(c)
	}
	info.Deps = append(info.Deps,
		&debug.Module{Sum: valid, Replace: &debug.Module{Path: "/private-local"}},
		&debug.Module{Sum: valid, Replace: &debug.Module{Path: "private-remote", Version: "v1.0.2"}},
		&debug.Module{Path: "private-missing", Version: "v1.0.0", Sum: "h1:" + strings.Repeat("?", 44)},
		&debug.Module{Path: "private-invalid", Version: "v1.0.0", Sum: "h1:c2hvcnQ="},
		&debug.Module{Path: "private-name", Version: "v1.0.0", Sum: "h2:" + valid[3:]},
		&debug.Module{Path: "private-other", Version: "v1.0.0", Sum: valid},
		&debug.Module{Path: "private-remote", Version: "v1.0.0", Sum: valid},
	)
	c := releaseDependencyCheck(info, sums)
	if c.Level != "low" || c.Fix == "" || !strings.Contains(c.Evidence, "Локальных замен — 1") ||
		!strings.Contains(c.Evidence, "данные сборки — 4") || !strings.Contains(c.Evidence, "Нет суммы в go.sum — 2") ||
		strings.Contains(fmt.Sprint(c), "private-") {
		t.Fatal(c)
	}
	info.Deps[0].Sum = other
	c = releaseDependencyCheck(info, sums)
	if c.Level != "high" || !strings.Contains(c.Evidence, "Расхождений — 1") || strings.Contains(fmt.Sprint(c), "private-") {
		t.Fatal(c)
	}
}

func TestReleaseLinuxPermissions(t *testing.T) {
	files := fstest.MapFS{
		"admin.json":         {Mode: 0600, Data: []byte("private-password")},
		"notifications.json": {Mode: 0600},
		"gpt.json":           {Mode: 0600},
		"rules.json":         {Mode: 0600},
		"ip_reputation.json": {Mode: 0600},
		"backup_config.json": {Mode: 0600},
		"certs":              {Mode: fs.ModeDir | 0700},
		"private-other":      {Mode: 0777},
	}
	if c := releasePermissionCheck("windows", nil); c.Level != "unknown" {
		t.Fatal(c)
	}
	if c := releasePermissionCheck("linux", files.Lstat); c.Level != "ok" || !strings.Contains(c.Evidence, "объектов — 7") {
		t.Fatal(c)
	}
	for name, obj := range files {
		if name == "private-other" {
			continue
		}
		obj.Mode |= 0040
		c := releasePermissionCheck("linux", files.Lstat)
		if c.Level != "medium" || !strings.Contains(c.Evidence, name) || c.Fix == "" || strings.Contains(fmt.Sprint(c), "private-") {
			t.Fatal(name, c)
		}
		obj.Mode &^= 0040
	}
	delete(files, "admin.json")
	if c := releasePermissionCheck("linux", files.Lstat); c.Level != "info" || !strings.Contains(c.Evidence, "admin.json") {
		t.Fatal(c)
	}
	files["admin.json"] = &fstest.MapFile{Mode: fs.ModeSymlink, Data: []byte("private-other")}
	files["certs"].Mode = 0600
	c := releasePermissionCheck("linux", func(name string) (fs.FileInfo, error) {
		if name == "gpt.json" {
			return nil, errors.New("private-error")
		}
		return files.Lstat(name)
	})
	if c.Level != "unknown" || !strings.Contains(c.Evidence, "admin.json") || !strings.Contains(c.Evidence, "gpt.json") ||
		!strings.Contains(c.Evidence, "certs") || strings.Contains(fmt.Sprint(c), "private-") {
		t.Fatal(c)
	}
	if c := releasePermissionCheck("linux", fstest.MapFS{}.Lstat); c.Level != "unknown" {
		t.Fatal(c)
	}
}
