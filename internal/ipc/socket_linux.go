package ipc

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

func Listen(dir string) (net.Listener, func(), error) {
	path := filepath.Join(dir, "agent.sock")
	// Hold a per-state filesystem lock for the lifetime of the listener. Never
	// unlink a socket belonging to another live VeyrNet instance.
	lock, e := os.OpenFile(filepath.Join(dir, "agent.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return nil, nil, e
	}
	if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		lock.Close()
		return nil, nil, errors.New("agent is already running for this state directory")
	}
	l, e := listen(path)
	if e != nil {
		lock.Close()
		return nil, nil, e
	}
	return l, func() { _ = lock.Close() }, nil
}
func listen(path string) (net.Listener, error) {
	if info, e := os.Lstat(path); e == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, errors.New("unexpected IPC socket path")
		}
		if e = os.Remove(path); e != nil {
			return nil, e
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return nil, e
	}
	l, e := net.Listen("unix", path)
	if e != nil {
		return nil, e
	}
	if e = os.Chmod(path, 0600); e != nil {
		l.Close()
		return nil, e
	}
	return l, nil
}

func dial(ctx context.Context, dir string) (net.Conn, error) {
	var d net.Dialer
	c, e := d.DialContext(ctx, "unix", filepath.Join(dir, "agent.sock"))
	if e != nil {
		return nil, e
	}
	raw, e := c.(*net.UnixConn).SyscallConn()
	if e != nil {
		c.Close()
		return nil, e
	}
	var uid *unix.Ucred
	e = raw.Control(func(fd uintptr) { uid, _ = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) })
	if e != nil || uid == nil || uid.Uid != 0 {
		c.Close()
		return nil, errors.New("Unix socket server is not running as root")
	}
	return c, nil
}
