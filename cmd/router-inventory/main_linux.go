// Local, one-shot inventory of Debian/Ubuntu services. Never accepts targets.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"router/internal/inventory"
	"syscall"
	"time"
)

func publish(raw []byte) error {
	const dir = "/run/router-inventory"
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() || st.Mode()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != 0 {
		return errors.New("invalid runtime directory")
	}
	f, err := os.CreateTemp(dir, ".inventory-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(raw); err == nil {
		err = f.Chmod(0640)
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), filepath.Join(dir, "services.json"))
}

func run() error {
	system := len(os.Args) == 2 && os.Args[1] == "--system"
	if !system && len(os.Args) != 1 {
		return errors.New("usage: router-inventory [--system]")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	h, err := inventory.CollectHost(ctx)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(h)
	if err != nil {
		return err
	}
	if len(raw) > 1<<20 {
		return errors.New("inventory too large")
	}
	if system {
		return publish(raw)
	}
	_, err = os.Stdout.Write(append(raw, '\n'))
	return err
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
