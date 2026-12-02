package searchworker

import (
	"fmt"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
)

const testModeEnv = "SEARCHWORKER_TEST_MODE"

// TestMain lets the test binary double as the worker: Subprocess re-execs
// os.Args[0] with SEARCHWORKER_TEST_MODE set, as cmd does with
// `interseptor __searchworker`. Every other mode is a worker that misbehaves.
func TestMain(m *testing.M) {
	switch os.Getenv(testModeEnv) {
	case "worker":
		os.Exit(Main(os.Stdin, os.Stdout))
	case "sleep": // never reads the request, never answers
		time.Sleep(time.Minute)
		os.Exit(0)
	case "garbage":
		fmt.Print("not a reply")
		os.Exit(0)
	case "oversized": // far more than the parent will read
		fmt.Print(`{"v":1,"error":"` + strings.Repeat("x", 1<<20) + `"}`)
		os.Exit(0)
	case "crash":
		os.Exit(3)
	case "wrong-count": // answers for one flow whatever was asked
		fmt.Print(`{"v":1,"matched":[true]}`)
		os.Exit(0)
	case "env": // reports what it inherited: [canary set, GOMEMLIMIT set]
		fmt.Printf(`{"v":1,"matched":[%t,%t]}`, os.Getenv("SEARCHWORKER_CANARY") != "", os.Getenv("GOMEMLIMIT") != "")
		os.Exit(0)
	case "hog": // no watchdog of its own: only the parent's resident-memory poll can stop it
		buf := make([]byte, 300<<20)
		for i := 0; i < len(buf); i += 4096 {
			buf[i] = 1
		}
		time.Sleep(time.Minute)
		runtime.KeepAlive(buf)
		os.Exit(0)
	}
	os.Exit(m.Run())
}
