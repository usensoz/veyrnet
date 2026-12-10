package agent

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"
)

func canonicalPrivate(private, pub string) bool {
	b, e := base64.StdEncoding.Strict().DecodeString(private)
	if e != nil || len(b) != 32 || base64.StdEncoding.EncodeToString(b) != private {
		return false
	}
	k, e := ecdh.X25519().NewPrivateKey(b)
	return e == nil && base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()) == pub
}
func ping(ctx context.Context, source, ip string) bool {
	ctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	if runtime.GOOS == "windows" {
		data, err := exec.CommandContext(ctx, filepath.Join(os.Getenv("SystemRoot"), "System32", "PING.EXE"), "-n", "1", "-w", "1000", "-S", source, ip).Output()
		return err == nil && bytes.Contains(bytes.ToUpper(data), []byte("TTL="))
	}
	return exec.CommandContext(ctx, "/usr/bin/ping", "-n", "-I", "veyrnet0", "-c", "1", "-W", "1", ip).Run() == nil
}
