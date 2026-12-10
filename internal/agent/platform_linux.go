package agent

import (
	"runtime"

	"golang.org/x/sys/unix"
)

func platform() string {
	var version unix.Utsname
	if unix.Uname(&version) != nil {
		return "linux/" + runtime.GOARCH
	}
	return "linux/" + runtime.GOARCH + " " + unix.ByteSliceToString(version.Release[:])
}
