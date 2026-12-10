package config

import (
	"errors"
	"os"
	"syscall"
)

func Privileged() bool { return os.Geteuid() == 0 }
func PrivateDir(path string) error {
	if e := os.MkdirAll(path, 0700); e != nil {
		return e
	}
	return CheckPrivate(path, true)
}
func CheckPrivate(path string, dir bool) error {
	fi, e := os.Lstat(path)
	if e != nil {
		return e
	}
	if fi.IsDir() != dir || (!dir && !fi.Mode().IsRegular()) || fi.Mode().Perm()&0077 != 0 ||
		fi.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return errors.New("expected an owner-only path owned by the current user")
	}
	return nil
}
