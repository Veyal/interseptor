package proxy

import (
	"errors"
	"io"
	"net"
	"time"
)

// errHeaderTooLarge aborts a read once a request head has used up its budget.
var errHeaderTooLarge = errors.New("proxy: request head too large")

// defaultMITMHeaderBytes caps the request head on an intercepted HTTPS/1.1
// tunnel at the same size net/http allows on the plain-HTTP listener (its
// DefaultMaxHeaderBytes), so both legs of the proxy refuse the same requests.
const defaultMITMHeaderBytes = 1 << 20

// headReadAheadSlack covers what bufio reads past the end of a head: a fill
// grabs up to its whole buffer, so the bytes of a body that follow the head on
// the same record are counted too.
const headReadAheadSlack = 4096

// headLimitReader bounds the bytes read while a request head is being parsed.
// It sits under the bufio.Reader that http.ReadRequest consumes, the same way
// net/http's connReader caps server reads. The cap is armed for the head only
// and disarmed for the body, which must stream at any size.
type headLimitReader struct {
	r      io.Reader
	remain int64
	armed  bool
	hit    bool // the limit stopped a read; the head was too large
}

// arm starts counting: at most n more bytes may be read.
func (l *headLimitReader) arm(n int64) {
	l.remain = n
	l.armed = true
	l.hit = false
}

// disarm removes the limit for the body phase.
func (l *headLimitReader) disarm() { l.armed = false }

func (l *headLimitReader) Read(p []byte) (int, error) {
	if !l.armed {
		return l.r.Read(p)
	}
	if l.remain <= 0 {
		l.hit = true
		return 0, errHeaderTooLarge
	}
	if int64(len(p)) > l.remain {
		p = p[:l.remain]
	}
	n, err := l.r.Read(p)
	l.remain -= int64(n)
	return n, err
}

// writeHeadTooLarge answers an oversized request head; the caller then closes
// the tunnel. Best-effort: the client may have stopped reading, and the write
// deadline keeps that from pinning this goroutine on the connection.
func writeHeadTooLarge(conn net.Conn) {
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(conn, "HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
}
