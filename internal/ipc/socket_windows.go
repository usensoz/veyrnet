package ipc

import (
	"context"
	"errors"
	"net"
	"path/filepath"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

const pipe = `\\.\pipe\VeyrNetAgent`

func Listen(dir string) (net.Listener, func(), error) {
	path, e := windows.UTF16PtrFromString(filepath.Join(dir, "agent.lock"))
	if e != nil {
		return nil, nil, e
	}
	lock, e := windows.CreateFile(path, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_ALWAYS, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if e != nil {
		return nil, nil, e
	}
	release := func() { _ = windows.CloseHandle(lock) }
	l, e := winio.ListenPipe(pipe, &winio.PipeConfig{SecurityDescriptor: "D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)"})
	if e != nil {
		release()
		return nil, nil, e
	}
	return l, release, nil
}
func dial(ctx context.Context, _ string) (net.Conn, error) {
	c, e := winio.DialPipeContext(ctx, pipe)
	if e != nil {
		return nil, e
	}
	if e = authenticateServer(c); e != nil {
		c.Close()
		return nil, e
	}
	return c, nil
}
func authenticateServer(c net.Conn) error {
	f, ok := c.(interface{ Fd() uintptr })
	if !ok {
		return errors.New("cannot verify named pipe server")
	}
	var pid uint32
	if e := windows.GetNamedPipeServerProcessId(windows.Handle(f.Fd()), &pid); e != nil {
		return e
	}
	p, e := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if e != nil {
		return e
	}
	defer windows.CloseHandle(p)
	var token windows.Token
	if e = windows.OpenProcessToken(p, windows.TOKEN_QUERY, &token); e != nil {
		return e
	}
	defer token.Close()
	if !token.IsElevated() {
		return errors.New("named pipe server lacks administrator privileges")
	}
	// Check that the authenticated PID still owns the connected instance.
	var current uint32
	if e = windows.GetNamedPipeServerProcessId(windows.Handle(f.Fd()), &current); e != nil || pid != current {
		return errors.New("named pipe server identity changed")
	}
	return nil
}
