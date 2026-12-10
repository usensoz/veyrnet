package agent

import (
	"fmt"
	"runtime"

	"golang.org/x/sys/windows"
)

func platform() string {
	version := windows.RtlGetVersion()
	return fmt.Sprintf("windows/%s NT %d.%d.%d", runtime.GOARCH, version.MajorVersion, version.MinorVersion, version.BuildNumber)
}
