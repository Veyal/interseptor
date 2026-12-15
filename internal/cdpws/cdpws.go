// Package cdpws is a minimal WebSocket client for the Chrome DevTools Protocol.
//
// Interseptor captures HTTP exchanges but cannot prove what a browser did with
// a response. Doing that means driving headless Chrome over CDP, which needs
// exactly one WebSocket: the browser-level endpoint on loopback. This package
// speaks just enough of RFC 6455 for that — the client handshake (with no
// Origin header, because Chrome rejects an unknown origin), masked client
// frames, and message reads that reassemble continuation frames, because a
// Page.captureScreenshot reply is several megabytes and Chrome fragments it.
//
// The package is deliberately small and stdlib-only: Interseptor ships a single
// static binary and takes no WebSocket dependency for one loopback socket.
package cdpws

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// Opcodes (RFC 6455 §5.2).
const (
	opContinuation = 0x0
	opText         = 0x1
	opBinary       = 0x2
	opClose        = 0x8
	opPing         = 0x9
	opPong         = 0xA
)

const (
	// handshakeTimeout bounds the upgrade when the caller's context carries no
	// deadline of its own.
	handshakeTimeout = 15 * time.Second
	// writeTimeout bounds one frame write, so a wedged peer cannot block a
	// caller forever.
	writeTimeout = 30 * time.Second
	// maxHandshakeBytes bounds the upgrade response.
	maxHandshakeBytes = 256 << 10
	// maxMessageBytes bounds one reassembled message. A full-page PNG is a few
	// megabytes of base64; 64 MiB leaves room without letting a peer grow the
	// buffer without bound.
	maxMessageBytes = 64 << 20
	// maxFrameBytes bounds the length one frame header may declare.
	maxFrameBytes = 64 << 20
)

// ErrClosed reports that the connection is closed — by the peer, or by Close.
var ErrClosed = errors.New("cdpws: connection closed")

// Conn is one WebSocket connection.
//
// ReadMessage is for a single reader goroutine (a CDP client has exactly one);
// writes are serialised and safe from any goroutine.
type Conn struct {
	conn net.Conn
	br   *bufio.Reader

	writeMu   sync.Mutex
	closeOnce sync.Once
	closed    bool // guarded by writeMu
}

// Dial opens a WebSocket to rawURL and completes the client handshake. Both
// ws(s):// and http(s):// URLs are accepted — CDP hands out ws:// URLs, but an
// http URL naming the same endpoint means the same socket.
//
// No Origin header is sent: Chrome answers an upgrade carrying an origin it does
// not know with 403, and this client only ever talks to a browser it launched.
func Dial(ctx context.Context, rawURL string) (*Conn, error) {
	u, err := parseEndpoint(rawURL)
	if err != nil {
		return nil, err
	}
	conn, err := dialTCP(ctx, u)
	if err != nil {
		return nil, err
	}

	deadline := time.Now().Add(handshakeTimeout)
	if d, ok := ctx.Deadline(); ok {
		deadline = d
	}
	if err := conn.SetDeadline(deadline); err != nil {
		conn.Close()
		return nil, err
	}
	// The handshake is read through a byte budget: textproto buffers a header
	// line until its newline, so a peer that never sends one would otherwise
	// grow the buffer until the deadline. Frames have their own caps, so the
	// budget is lifted once the handshake is in — and the reader is kept,
	// because the first frame may already be buffered behind the headers.
	lim := &io.LimitedReader{R: conn, N: maxHandshakeBytes}
	br := bufio.NewReaderSize(lim, 32<<10)
	stop := watchContext(ctx, conn)
	key := newKey()
	writeErr := writeHandshake(conn, u, key)
	var status int
	var accept string
	if writeErr == nil {
		status, accept, err = readHandshake(br)
	}
	stop()
	if writeErr != nil {
		conn.Close()
		return nil, fmt.Errorf("cdpws: write handshake: %w", writeErr)
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	if status != 101 {
		conn.Close()
		return nil, fmt.Errorf("cdpws: handshake failed: HTTP %d", status)
	}
	if accept != acceptKey(key) {
		conn.Close()
		return nil, errors.New("cdpws: bad Sec-WebSocket-Accept (handshake not honored)")
	}
	// The handshake is done: clear the deadline so frame reads are governed by
	// their own contexts, and lift the handshake byte budget.
	lim.N = math.MaxInt64
	if err := conn.SetDeadline(time.Time{}); err != nil {
		conn.Close()
		return nil, err
	}
	return &Conn{conn: conn, br: br}, nil
}

// parseEndpoint validates rawURL and normalises it to a URL whose scheme is ws
// or wss and whose host carries an explicit port.
func parseEndpoint(rawURL string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, fmt.Errorf("cdpws: invalid URL %q", rawURL)
	}
	var secure bool
	switch strings.ToLower(u.Scheme) {
	case "ws", "http":
	case "wss", "https":
		secure = true
	default:
		return nil, fmt.Errorf("cdpws: invalid URL %q: scheme must be ws, wss, http or https", rawURL)
	}
	if u.Hostname() == "" {
		return nil, fmt.Errorf("cdpws: invalid URL %q: no host", rawURL)
	}
	if secure {
		u.Scheme = "wss"
	} else {
		u.Scheme = "ws"
	}
	if u.Port() == "" {
		if secure {
			u.Host += ":443"
		} else {
			u.Host += ":80"
		}
	}
	return u, nil
}

func dialTCP(ctx context.Context, u *url.URL) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	if u.Scheme == "wss" {
		d := &tls.Dialer{
			NetDialer: dialer,
			Config:    &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12},
		}
		conn, err := d.DialContext(ctx, "tcp", u.Host)
		if err != nil {
			return nil, fmt.Errorf("cdpws: dial %s: %w", u.Host, err)
		}
		return conn, nil
	}
	conn, err := dialer.DialContext(ctx, "tcp", u.Host)
	if err != nil {
		return nil, fmt.Errorf("cdpws: dial %s: %w", u.Host, err)
	}
	return conn, nil
}

// watchContext aborts blocked I/O on conn when ctx ends. It returns a stop
// function that reports whether the context fired, so the caller can clear the
// deadline the watcher installed.
func watchContext(ctx context.Context, conn net.Conn) func() bool {
	if ctx.Done() == nil {
		return func() bool { return false }
	}
	done := make(chan struct{})
	stopped := make(chan bool, 1)
	go func() {
		fired := false
		select {
		case <-ctx.Done():
			fired = true
			_ = conn.SetDeadline(time.Now())
		case <-done:
		}
		stopped <- fired
	}()
	var once sync.Once
	var fired bool
	return func() bool {
		once.Do(func() {
			close(done)
			fired = <-stopped
		})
		return fired
	}
}

// WriteJSON sends v as one text message.
func (c *Conn) WriteJSON(v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("cdpws: marshal: %w", err)
	}
	return c.writeFrame(opText, data)
}

func (c *Conn) writeFrame(opcode byte, payload []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed {
		return ErrClosed
	}
	if err := c.conn.SetWriteDeadline(time.Now().Add(writeTimeout)); err != nil {
		return err
	}
	if _, err := c.conn.Write(encodeClientFrame(opcode, payload)); err != nil {
		return err
	}
	return nil
}

// ReadMessage reads one complete text (or binary) message. Continuation frames
// are reassembled, pings are answered with pongs, and ctx cancellation aborts a
// blocked read. A peer-initiated close ends the connection and returns
// ErrClosed.
//
// Cancelling ctx while a frame is in flight unblocks the read, but the rest of
// that frame stays in the socket buffer: the stream is then desynchronised, so
// the connection must be closed rather than read again. Interseptor's CDP client
// never reuses a cancelled connection — it closes the socket when the render
// ends, including on context cancellation.
func (c *Conn) ReadMessage(ctx context.Context) ([]byte, error) {
	stop := watchContext(ctx, c.conn)
	defer func() {
		if stop() {
			// The watcher poisoned the read deadline to unblock us; leave the
			// connection usable for a caller whose context recovered.
			_ = c.conn.SetReadDeadline(time.Time{})
		}
	}()

	var (
		message []byte
		started bool
	)
	for {
		fin, opcode, payload, err := c.readFrame()
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return nil, ctxErr
			}
			return nil, err
		}
		switch opcode {
		case opPing:
			if err := c.writeFrame(opPong, payload); err != nil {
				return nil, err
			}
			continue
		case opPong:
			continue
		case opClose:
			_ = c.writeFrame(opClose, closeReplyPayload(payload))
			return nil, ErrClosed
		case opText, opBinary:
			if started {
				return nil, errors.New("cdpws: new data frame before the previous message finished")
			}
			started = true
			message = payload
		case opContinuation:
			if !started {
				return nil, errors.New("cdpws: continuation frame without a message")
			}
			message = append(message, payload...)
		default:
			return nil, fmt.Errorf("cdpws: unsupported opcode %d", opcode)
		}
		if len(message) > maxMessageBytes {
			return nil, fmt.Errorf("cdpws: message exceeds %d bytes", maxMessageBytes)
		}
		if fin {
			return message, nil
		}
	}
}

// readFrame reads one frame. Server frames must not be masked, but a masked
// frame is unmasked rather than rejected: an error here would only make a
// tolerant-client problem harder to diagnose.
func (c *Conn) readFrame() (fin bool, opcode byte, payload []byte, err error) {
	var head [2]byte
	if _, err := io.ReadFull(c.br, head[:]); err != nil {
		return false, 0, nil, err
	}
	fin = head[0]&0x80 != 0
	opcode = head[0] & 0x0f
	masked := head[1]&0x80 != 0
	n := uint64(head[1] & 0x7f)
	switch n {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(c.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		n = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(c.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		n = binary.BigEndian.Uint64(ext[:])
	}
	if n > maxFrameBytes {
		return false, 0, nil, fmt.Errorf("cdpws: frame too large: %d bytes", n)
	}
	var mask [4]byte
	if masked {
		if _, err := io.ReadFull(c.br, mask[:]); err != nil {
			return false, 0, nil, err
		}
	}
	payload = make([]byte, n)
	if _, err := io.ReadFull(c.br, payload); err != nil {
		return false, 0, nil, err
	}
	if masked {
		for i := range payload {
			payload[i] ^= mask[i%4]
		}
	}
	return fin, opcode, payload, nil
}

// Close sends a close frame, then closes the socket. It is safe to call more
// than once and after a failed read.
func (c *Conn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		_ = c.writeFrame(opClose, closeReplyPayload(nil))
		c.writeMu.Lock()
		c.closed = true
		c.writeMu.Unlock()
		err = c.conn.Close()
	})
	return err
}

// --- handshake --------------------------------------------------------------

func writeHandshake(conn net.Conn, u *url.URL, key string) error {
	path := u.RequestURI()
	if path == "" {
		path = "/"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "GET %s HTTP/1.1\r\n", path)
	fmt.Fprintf(&b, "Host: %s\r\n", u.Host)
	b.WriteString("Upgrade: websocket\r\n")
	b.WriteString("Connection: Upgrade\r\n")
	fmt.Fprintf(&b, "Sec-WebSocket-Key: %s\r\n", key)
	b.WriteString("Sec-WebSocket-Version: 13\r\n")
	// Deliberately no Origin: Chrome refuses an upgrade from an origin it does
	// not know, and this client only talks to a browser it started itself.
	b.WriteString("\r\n")
	_, err := conn.Write([]byte(b.String()))
	return err
}

// readHandshake reads the upgrade response and returns its status and the
// Sec-WebSocket-Accept value. Subsequent frames remain buffered in br.
func readHandshake(br *bufio.Reader) (status int, accept string, err error) {
	tp := textproto.NewReader(br)
	line, err := tp.ReadLine()
	if err != nil {
		return 0, "", fmt.Errorf("cdpws: read handshake: %w", err)
	}
	parts := strings.SplitN(line, " ", 3)
	if len(parts) < 2 {
		return 0, "", fmt.Errorf("cdpws: malformed status line %q", line)
	}
	status, err = strconv.Atoi(parts[1])
	if err != nil {
		return 0, "", fmt.Errorf("cdpws: malformed status line %q", line)
	}
	hdr, err := tp.ReadMIMEHeader()
	if err != nil {
		return status, "", fmt.Errorf("cdpws: read handshake headers: %w", err)
	}
	return status, hdr.Get("Sec-WebSocket-Accept"), nil
}

func newKey() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand does not fail in practice; if it ever does, a zero key
		// still produces a valid (if predictable) handshake for loopback use.
		return base64.StdEncoding.EncodeToString(b[:])
	}
	return base64.StdEncoding.EncodeToString(b[:])
}

func acceptKey(key string) string {
	h := sha1.New() //nolint:gosec // mandated by RFC 6455 §4.2.2
	h.Write([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

// encodeClientFrame builds a masked, unfragmented client frame (clients MUST
// mask, RFC 6455 §5.3).
func encodeClientFrame(opcode byte, payload []byte) []byte {
	var mask [4]byte
	if _, err := rand.Read(mask[:]); err != nil {
		// A zero mask still masks nothing away; loopback CDP does not care.
		mask = [4]byte{}
	}
	hdr := make([]byte, 0, 14)
	hdr = append(hdr, 0x80|opcode) // FIN + opcode
	switch n := len(payload); {
	case n < 126:
		hdr = append(hdr, 0x80|byte(n))
	case n < 1<<16:
		hdr = append(hdr, 0x80|126)
		hdr = binary.BigEndian.AppendUint16(hdr, uint16(n))
	default:
		hdr = append(hdr, 0x80|127)
		hdr = binary.BigEndian.AppendUint64(hdr, uint64(n))
	}
	hdr = append(hdr, mask[:]...)

	out := make([]byte, 0, len(hdr)+len(payload))
	out = append(out, hdr...)
	for i, c := range payload {
		out = append(out, c^mask[i%4])
	}
	return out
}

// closeReplyPayload returns the payload for the close frame that answers a
// peer-initiated close: its status code when one was sent, otherwise nothing.
func closeReplyPayload(payload []byte) []byte {
	if len(payload) >= 2 {
		return payload[:2]
	}
	return nil
}
