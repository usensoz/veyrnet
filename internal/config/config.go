package config

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

func Env(key, value string) string {
	if v := os.Getenv("VEYRNET_" + key); v != "" {
		return v
	}
	return value
}
func State(component string) string {
	base := "/var/lib/veyrnet"
	if runtime.GOOS == "windows" {
		base = filepath.Join(os.Getenv("ProgramData"), "VeyrNet")
	}
	return Env("STATE_DIR", filepath.Join(base, component))
}

// Check the shared ProgramData directory before trusting any default state path.
func ProtectStateParent(path string) error {
	if runtime.GOOS != "windows" {
		return nil
	}
	base := filepath.Join(os.Getenv("ProgramData"), "VeyrNet")
	if strings.EqualFold(filepath.Dir(filepath.Clean(path)), base) {
		return PrivateDir(base)
	}
	return nil
}
func Atomic(path string, data []byte) error {
	f, e := os.CreateTemp(filepath.Dir(path), ".veyrnet-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, e = f.Write(data); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	return os.Rename(f.Name(), path)
}
func SecretFile(path string) ([]byte, error) {
	if e := CheckPrivate(path, false); e != nil {
		return nil, e
	}
	info, e := os.Stat(path)
	if e != nil || info.Size() > 4096 {
		return nil, errors.New("unable to read protected secret file")
	}
	return os.ReadFile(path)
}
