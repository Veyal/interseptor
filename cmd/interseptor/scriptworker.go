package main

import (
	"os"

	"github.com/Veyal/interseptor/internal/scriptworker"
	"github.com/Veyal/interseptor/internal/searchworker"
)

// The workers are re-execs of this binary: `interseptor __scriptworker` for
// collection scripts and `interseptor __searchworker` for saved-search
// predicates. They are handled in init so they never reach flag parsing,
// project setup or any listener: the process only speaks its protocol on
// stdin/stdout.
func init() {
	if len(os.Args) < 2 {
		return
	}
	switch os.Args[1] {
	case "__scriptworker":
		os.Exit(runScriptWorker())
	case "__searchworker":
		os.Exit(searchworker.Main(os.Stdin, os.Stdout))
	}
}

// newSearchScripts is how the server evaluates saved-search predicates: each
// search in its own short-lived worker, stopped when it outgrows its memory
// ceiling or its deadline. There is no in-process opt-out, because the
// flow-search routes take scripts from callers that are not trusted.
func newSearchScripts() *searchworker.Subprocess { return &searchworker.Subprocess{} }

// envScriptsInProcess opts trusted collection scripts out of worker isolation
// (faster, but a runaway script can use unbounded memory in this process).
const envScriptsInProcess = "INTERSEPTOR_SCRIPTS_INPROCESS"

// newScriptRouter is the script-engine policy of every host process (server
// and CLI): scripts run in the re-exec'd worker, which is killed on timeout or
// memory breach and never inherits this environment. Only a script the owner
// trusted ever reaches an engine, and only INTERSEPTOR_SCRIPTS_INPROCESS=1 lets
// those run in-process. Overridable for tests.
var newScriptRouter = func() scriptworker.Router {
	return scriptworker.Router{
		Worker:           scriptworker.Subprocess{},
		InProcessTrusted: os.Getenv(envScriptsInProcess) == "1",
	}
}

func runScriptWorker() int {
	err := scriptworker.Serve(os.Stdin, os.Stdout, scriptworker.WorkerConfig{
		OnMemoryBreach: func() { os.Exit(scriptworker.ExitMemory) },
	})
	if err != nil {
		return scriptworker.ExitProto
	}
	return scriptworker.ExitOK
}
