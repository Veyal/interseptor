//go:build unix

package searchworker

import (
	"os"
	"runtime"
	"syscall"
)

// peakRSS is the largest resident size a reaped worker reached, in bytes, or 0
// when the system did not report it.
func peakRSS(state *os.ProcessState) uint64 {
	usage, ok := state.SysUsage().(*syscall.Rusage)
	if !ok || usage.Maxrss <= 0 {
		return 0
	}
	if runtime.GOOS == "darwin" || runtime.GOOS == "ios" {
		return uint64(usage.Maxrss) // bytes
	}
	return uint64(usage.Maxrss) << 10 // kilobytes elsewhere
}
