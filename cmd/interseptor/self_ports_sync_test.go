package main

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSerializedSyncNeverOverlaps(t *testing.T) {
	var inside, maxInside atomic.Int32
	sync1 := serializedSync(func() {
		n := inside.Add(1)
		for {
			m := maxInside.Load()
			if n <= m || maxInside.CompareAndSwap(m, n) {
				break
			}
		}
		time.Sleep(time.Millisecond)
		inside.Add(-1)
	})
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); sync1() }()
	}
	wg.Wait()
	if maxInside.Load() != 1 {
		t.Fatalf("callbacks overlapped: max concurrent = %d", maxInside.Load())
	}
}

// A delayed protection release (timer) racing a new rebind must never publish a
// stale set last: each sync reads the live set and publishes under one lock.
func TestSerializedSyncExpiryRacingRebindPublishesLatest(t *testing.T) {
	for i := 0; i < 50; i++ {
		var stateMu sync.Mutex
		live := "old"
		var published atomic.Value
		published.Store("")
		syncFn := serializedSync(func() {
			stateMu.Lock()
			snap := live
			stateMu.Unlock()
			time.Sleep(200 * time.Microsecond) // window between read and publish
			published.Store(snap)
		})
		setLive := func(v string) { stateMu.Lock(); live = v; stateMu.Unlock() }
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); syncFn() }()                 // expiry timer firing on the old state
		go func() { defer wg.Done(); setLive("new"); syncFn() }() // rebind widening
		wg.Wait()
		if got := published.Load(); got != "new" {
			t.Fatalf("iteration %d: stale set published last: %v", i, got)
		}
	}
}
