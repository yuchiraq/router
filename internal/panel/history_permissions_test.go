package panel

import (
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"
)

func TestHistoryPermissions(t *testing.T) {
	const db = "history/router.sqlite"
	const summary = "diagnostics-history.json"
	files := fstest.MapFS{
		"history":               {Mode: fs.ModeDir | 0700},
		db:                      {Mode: 0600, Data: []byte("private-data")},
		summary:                 {Mode: 0600},
		"history/private-other": {Mode: 0777},
	}
	for _, platform := range []string{"windows", "darwin"} {
		if c := historyPermissionCheck(platform, nil); c.Level != "unknown" || c.Fix == "" {
			t.Fatal(c)
		}
	}
	check := func(want, name string) {
		t.Helper()
		c := historyPermissionCheck("linux", files.Lstat)
		if c.ID != "history.permissions" || c.Level != want || c.Evidence == "" || c.Verify == "" ||
			(c.Fix == "") != (want == "ok") || !strings.Contains(c.Evidence, name) || strings.Contains(fmt.Sprint(c), "private-") {
			t.Fatalf("want %q for %q, got %+v", want, name, c)
		}
	}
	// A SQLite database may have none of the transient sidecars.
	check("ok", db)
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		files[db+suffix] = &fstest.MapFile{Mode: 0600}
		check("ok", db+suffix)
	}
	for _, name := range []string{"history", db, db + "-wal", db + "-shm", db + "-journal", summary} {
		original := files[name]
		for _, bits := range []fs.FileMode{0040, 0002, 0001} {
			files[name] = &fstest.MapFile{Mode: original.Mode | bits}
			check("medium", name)
		}
		files[name] = &fstest.MapFile{Mode: original.Mode &^ 0200}
		check("low", name)
		files[name] = &fstest.MapFile{Mode: fs.ModeSymlink, Data: []byte("private-target")}
		check("unknown", name)
		files[name] = original
	}
	delete(files, summary)
	check("info", summary)
	delete(files, db)
	check("unknown", db)
	files = fstest.MapFS{summary: {Mode: 0600}}
	check("unknown", "history")
}

func TestHistoryPermissionsDoNotFollowDirectoryLink(t *testing.T) {
	files := fstest.MapFS{
		"history":                  {Mode: fs.ModeSymlink, Data: []byte("private-target")},
		"diagnostics-history.json": {Mode: 0600},
	}
	inspect := func(name string) (fs.FileInfo, error) {
		if strings.HasPrefix(name, "history/") {
			t.Fatalf("unexpected traversal of linked directory: %s", name)
		}
		return files.Lstat(name)
	}
	if c := historyPermissionCheck("linux", inspect); c.Level != "unknown" || strings.Contains(fmt.Sprint(c), "private-") {
		t.Fatal(c)
	}
	files["diagnostics-history.json"].Mode = 0644
	if c := historyPermissionCheck("linux", inspect); c.Level != "medium" || !strings.Contains(c.Evidence, "0644") {
		t.Fatal(c)
	}
}

func TestHistoryPermissionsInaccessibleSidecar(t *testing.T) {
	files := fstest.MapFS{
		"history":                  {Mode: fs.ModeDir | 0700},
		"history/router.sqlite":    {Mode: 0600},
		"diagnostics-history.json": {Mode: 0600},
	}
	c := historyPermissionCheck("linux", func(name string) (fs.FileInfo, error) {
		if name == "history/router.sqlite-shm" {
			return nil, errors.New("private-path")
		}
		return files.Lstat(name)
	})
	if c.Level != "unknown" || !strings.Contains(c.Evidence, "router.sqlite-shm") || strings.Contains(fmt.Sprint(c), "private-") {
		t.Fatal(c)
	}
}
