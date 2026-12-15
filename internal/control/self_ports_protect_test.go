package control

import (
	"net/http"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

func TestRebindProtectsOldAndNewPortsWhilePersistencePaused(t *testing.T) {
	h, _, _ := newHub(t)
	rb := &exposureRebinder{addrs: []string{"127.0.0.1:18080"}}
	h.rebind = rb
	h.SetSelfAddr("127.0.0.1:19966")
	h.selfDrainGrace = 20 * time.Millisecond
	var syncs atomic.Int32
	h.SyncSelfPorts = func() { syncs.Add(1) }

	entered, release := make(chan struct{}), make(chan struct{})
	h.setSettings = func(map[string]string) error {
		close(entered)
		<-release
		return http.ErrAbortHandler
	}
	done := make(chan int)
	go func() { done <- putSettingsBody(t, h, `{"proxyAddrs":["127.0.0.1:18081"]}`).Code }()
	<-entered
	// the new listener is already serving; both old and new ports are own ports
	got := h.ownListenerPorts()
	if !slices.Contains(got, 18080) || !slices.Contains(got, 18081) || !slices.Contains(got, 19966) {
		t.Fatalf("own ports while paused = %v", got)
	}
	if !h.isOwnListenerPort(18081) || !h.isOwnListenerPort(18080) {
		t.Fatal("isOwnListener misses a protected port")
	}
	if syncs.Load() == 0 {
		t.Fatal("proxy self ports not widened before serving")
	}
	close(release)
	if code := <-done; code != http.StatusInternalServerError {
		t.Fatalf("status %d", code)
	}
	// rolled back: old listener restored, new one draining, still protected
	if !slices.Contains(h.ownListenerPorts(), 18081) {
		t.Fatal("new port unprotected before old listener drained")
	}
	deadline := time.Now().Add(2 * time.Second)
	for len(h.protectedSelfAddrs()) != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("protection never released: %v", h.protectedSelfAddrs())
		}
		time.Sleep(5 * time.Millisecond)
	}
	if slices.Contains(h.ownListenerPorts(), 18081) {
		t.Fatal("rolled-back port still protected after release")
	}
}

func TestControlRebindProtectsNewAddrBeforeServing(t *testing.T) {
	h, _, _ := newHub(t)
	h.SetSelfAddr("127.0.0.1:19966")
	h.selfDrainGrace = 10 * time.Millisecond
	cr := &protectCheckRebinder{}
	h.ctrlRebind = cr
	cr.h = h
	if rec := putSettingsBody(t, h, `{"controlAddr":"127.0.0.1:19967"}`); rec.Code != http.StatusOK {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if !cr.protectedAtRebind {
		t.Fatal("new control port not protected when the listener started serving")
	}
}

type protectCheckRebinder struct {
	h                 *Hub
	protectedAtRebind bool
}

func (r *protectCheckRebinder) Rebind(addr string) error {
	r.protectedAtRebind = slices.Contains(r.h.ownListenerPorts(), 19967)
	return nil
}
func (r *protectCheckRebinder) Addr() string { return "127.0.0.1:19966" }
