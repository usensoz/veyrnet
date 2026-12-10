package config

import (
	"errors"
	"golang.org/x/sys/windows"
	"os"
	"path/filepath"
	"strings"
	"unsafe"
)

const access = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

func Privileged() bool {
	sid, e := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if e != nil {
		return false
	}
	ok, e := windows.Token(0).IsMember(sid)
	return e == nil && ok
}
func PrivateDir(path string) error {
	if _, e := os.Lstat(path); errors.Is(e, os.ErrNotExist) {
		if e = os.MkdirAll(filepath.Dir(path), 0700); e != nil {
			return e
		}
		sd, e := windows.SecurityDescriptorFromString(access)
		if e != nil {
			return e
		}
		p, e := windows.UTF16PtrFromString(path)
		if e != nil {
			return e
		}
		attrs := windows.SecurityAttributes{SecurityDescriptor: sd}
		attrs.Length = uint32(unsafe.Sizeof(attrs))
		if e = windows.CreateDirectory(p, &attrs); e != nil && !errors.Is(e, windows.ERROR_ALREADY_EXISTS) {
			return e
		}
	}
	return CheckPrivate(path, true)
}
func CheckPrivate(path string, dir bool) error {
	p, e := windows.UTF16PtrFromString(path)
	if e != nil {
		return e
	}
	attrs, e := windows.GetFileAttributes(p)
	if e != nil {
		return e
	}
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || (attrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0) != dir {
		return errors.New("unexpected protected path type")
	}
	sd, e := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.OWNER_SECURITY_INFORMATION)
	if e != nil {
		return e
	}
	owner, _, e := sd.Owner()
	if e != nil {
		return e
	}
	current, e := windows.GetCurrentProcessToken().GetTokenUser()
	if e != nil {
		return e
	}
	if owner.String() != "S-1-5-18" && owner.String() != "S-1-5-32-544" && !owner.Equals(current.User.Sid) {
		return errors.New("protected path owner is untrusted")
	}
	dacl, _, e := sd.DACL()
	if e != nil || dacl == nil || dacl.AceCount == 0 {
		return errors.New("missing protected path ACL")
	}
	raw := sd.String()
	_, raw, ok := strings.Cut(raw, "D:")
	if !ok || strings.Contains(raw, "S:") {
		return errors.New("unexpected protected path ACL")
	}
	for _, ace := range strings.Split(raw, "(")[1:] {
		fields := strings.Split(strings.TrimSuffix(ace, ")"), ";")
		if len(fields) != 6 || fields[0] != "A" || (fields[5] != "SY" && fields[5] != "BA" && fields[5] != current.User.Sid.String()) {
			return errors.New("protected path ACL grants access to another identity")
		}
	}
	return nil
}
