package proxy

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestHeadLimitReader(t *testing.T) {
	t.Run("under the limit passes everything", func(t *testing.T) {
		l := &headLimitReader{r: strings.NewReader("hello")}
		l.arm(10)
		got, err := io.ReadAll(l)
		if err != nil {
			t.Fatalf("ReadAll: %v", err)
		}
		if string(got) != "hello" {
			t.Fatalf("read %q, want %q", got, "hello")
		}
		if l.hit {
			t.Fatal("hit = true, want false (5 of 10 bytes)")
		}
	})

	t.Run("exactly at the limit is allowed", func(t *testing.T) {
		l := &headLimitReader{r: strings.NewReader("hello")}
		l.arm(5)
		got, err := io.ReadAll(l)
		// The five allowed bytes arrive; the read that would need a sixth fails.
		if !errors.Is(err, errHeaderTooLarge) {
			t.Fatalf("err = %v, want errHeaderTooLarge", err)
		}
		if string(got) != "hello" {
			t.Fatalf("read %q, want %q", got, "hello")
		}
		if !l.hit {
			t.Fatal("hit = false, want true")
		}
	})

	t.Run("over the limit fails", func(t *testing.T) {
		l := &headLimitReader{r: strings.NewReader("hello")}
		l.arm(3)
		got, err := io.ReadAll(l)
		if !errors.Is(err, errHeaderTooLarge) {
			t.Fatalf("err = %v, want errHeaderTooLarge", err)
		}
		if string(got) != "hel" {
			t.Fatalf("read %q, want %q", got, "hel")
		}
		if !l.hit {
			t.Fatal("hit = false, want true")
		}
	})

	t.Run("disarmed reads are unlimited", func(t *testing.T) {
		l := &headLimitReader{r: strings.NewReader(strings.Repeat("x", 8192))}
		l.arm(4)
		buf := make([]byte, 2)
		if _, err := io.ReadFull(l, buf); err != nil {
			t.Fatalf("read before disarm: %v", err)
		}
		l.disarm()
		rest, err := io.ReadAll(l)
		if err != nil {
			t.Fatalf("ReadAll after disarm: %v", err)
		}
		if len(rest) != 8190 {
			t.Fatalf("read %d bytes after disarm, want 8190", len(rest))
		}
		if l.hit {
			t.Fatal("hit = true, want false after disarm")
		}
	})
}

// oversizedRequest builds a well-formed request whose header lines exceed size
// bytes, so the head parser keeps reading far past any sane cap.
func oversizedRequest(host string, size int) string {
	var b strings.Builder
	b.WriteString("GET /oversized HTTP/1.1\r\nHost: " + host + "\r\n")
	for b.Len() < size {
		b.WriteString("X-Pad-" + strconv.Itoa(b.Len()) + ": " + strings.Repeat("a", 64) + "\r\n")
	}
	b.WriteString("\r\n")
	return b.String()
}

// An intercepted HTTPS/1.1 request head larger than the cap is refused with 431
// and the tunnel is closed, instead of buffering whatever the client sends.
func TestMITMRequestHeaderLimitRejectsOversizedHead(t *testing.T) {
	rig := newMITMAbortHarness(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/upload" {
			body, _ := io.ReadAll(r.Body)
			fmt.Fprintf(w, "%d %x", len(body), sha256.Sum256(body))
			return
		}
		_, _ = io.WriteString(w, "ok")
	})
	rig.srv.SetMaxMITMHeaderBytes(8 << 10)
	host := strings.TrimPrefix(rig.origin.URL, "https://")

	t.Run("oversized head gets 431 or a closed tunnel", func(t *testing.T) {
		conn := rig.dial()
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		// The client keeps writing; the proxy must stop reading long before 64 KiB.
		_, _ = io.WriteString(conn, oversizedRequest(host, 64<<10))

		data, rerr := io.ReadAll(io.LimitReader(conn, 8<<10))
		t.Logf("read back %d bytes: %q", len(data), data)
		var ne net.Error
		if len(data) == 0 && errors.As(rerr, &ne) && ne.Timeout() {
			t.Fatalf("tunnel neither answered nor closed: %v", rerr)
		}
		if len(data) > 4096 {
			t.Fatalf("read %d bytes back, want at most a few KiB", len(data))
		}
		if len(data) > 0 && !strings.HasPrefix(string(data), "HTTP/1.1 431") {
			t.Fatalf("response = %q, want a 431", data)
		}
	})

	t.Run("a new tunnel still works", func(t *testing.T) {
		conn := rig.dial()
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		fmt.Fprintf(conn, "GET /ok HTTP/1.1\r\nHost: %s\r\n\r\n", host)
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatalf("read response: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}
	})

	t.Run("a body larger than the cap still streams", func(t *testing.T) {
		conn := rig.dial()
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
		body := bytes.Repeat([]byte("b"), 1<<20)
		var head strings.Builder
		head.WriteString("POST /upload HTTP/1.1\r\nHost: " + host + "\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n")
		for head.Len() < 4096 {
			head.WriteString("X-Pad: " + strings.Repeat("p", 64) + "\r\n")
		}
		head.WriteString("\r\n")
		if _, err := io.WriteString(conn, head.String()); err != nil {
			t.Fatalf("write head: %v", err)
		}
		if _, err := conn.Write(body); err != nil {
			t.Fatalf("write body: %v", err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatalf("read response: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}
		got, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		want := fmt.Sprintf("%d %x", len(body), sha256.Sum256(body))
		if string(got) != want {
			t.Fatalf("origin saw %q, want %q (body must not be counted against the head cap)", got, want)
		}
	})

	// Control: the same head is forwarded when the cap is large enough, so the
	// 431 above comes from the cap and not from the request being malformed.
	t.Run("the same head is forwarded under a larger cap", func(t *testing.T) {
		rig.srv.SetMaxMITMHeaderBytes(1 << 20)
		conn := rig.dial()
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.WriteString(conn, oversizedRequest(host, 64<<10)); err != nil {
			t.Fatalf("write head: %v", err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatalf("read response: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}
	})
}
