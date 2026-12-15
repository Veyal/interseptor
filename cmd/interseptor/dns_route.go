package main

import (
	"errors"
	"fmt"
	"sync"

	"github.com/Veyal/interseptor/internal/control"
	"github.com/Veyal/interseptor/internal/dnsroute"
	"github.com/Veyal/interseptor/internal/store"
)

type routePreparer func(raw string, ca []byte, cfg dnsroute.Config) (func(), error)

// restoreRoute loads the saved upstream proxy, its CA and the DNS route as one
// snapshot, validates every target first, and only then publishes them. Any
// read, validation or preparation error is returned (fail closed: never direct
// routing or system DNS). Messages never repeat the stored URL, which may embed
// credentials.
func restoreRoute(st *store.Store, targets ...routePreparer) error {
	saved, err := control.LoadSavedRoute(st)
	if err != nil {
		return fmt.Errorf("saved route settings: %w", err)
	}
	applies := make([]func(), 0, len(targets))
	for _, prepare := range targets {
		apply, err := prepare(saved.Upstream, saved.CA, saved.DNS)
		if err != nil {
			return errors.New("saved upstream proxy, CA or DNS settings are invalid or could not be applied; fix them in the project settings before starting")
		}
		applies = append(applies, apply)
	}
	for _, apply := range applies {
		apply()
	}
	return nil
}

// serializedSync wraps a self-port reconcile (reads of the live listener sets
// plus publish) in one mutex, so a delayed protection release and a new rebind
// can never interleave and publish a stale set.
func serializedSync(fn func()) func() {
	var mu sync.Mutex
	return func() {
		mu.Lock()
		defer mu.Unlock()
		fn()
	}
}
