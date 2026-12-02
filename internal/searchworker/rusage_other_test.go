//go:build !unix

package searchworker

import "os"

// peakRSS is not reported on this platform.
func peakRSS(*os.ProcessState) uint64 { return 0 }
