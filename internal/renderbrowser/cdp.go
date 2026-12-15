package renderbrowser

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	"github.com/Veyal/interseptor/internal/cdpws"
)

const (
	// eventBuffer holds dispatching CDP events. The render loop consumes them in
	// order; if it falls this far behind the browser, events are dropped and the
	// evidence says so rather than the reader goroutine blocking (a blocked
	// reader would stop command responses too, deadlocking the caller).
	eventBuffer = 4096
)

// cdpEvent is one DevTools event, tagged with the session that produced it.
type cdpEvent struct {
	Method    string
	Params    json.RawMessage
	SessionID string
}

// cdpMessage is one wire message: either a command response (ID set) or an
// event (Method set).
type cdpMessage struct {
	ID        *int64          `json:"id,omitempty"`
	Method    string          `json:"method,omitempty"`
	Params    json.RawMessage `json:"params,omitempty"`
	SessionID string          `json:"sessionId,omitempty"`
	Result    json.RawMessage `json:"result,omitempty"`
	Error     *cdpError       `json:"error,omitempty"`
}

// cdpError is the error object a DevTools command response may carry.
type cdpError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    string `json:"data"`
}

func (e *cdpError) Error() string {
	if e.Data != "" {
		return fmt.Sprintf("%s (%d): %s", e.Message, e.Code, e.Data)
	}
	return fmt.Sprintf("%s (%d)", e.Message, e.Code)
}

// cdpClient is a CDP connection with one reader goroutine.
//
// The reader parses every message and either hands it to the command waiter that
// owns its id or queues it for the render loop. That split is what lets the loop
// dismiss a dialog or fulfil a paused request while it is still waiting for some
// other command's response — dialogs in particular block the renderer until they
// are answered, so a synchronous request/response client would deadlock.
type cdpClient struct {
	conn   *cdpws.Conn
	events chan cdpEvent
	done   chan struct{}

	mu           sync.Mutex
	nextID       int64
	pending      map[int64]chan cdpMessage
	readErr      error
	dropped      int64
	closeOnce    sync.Once
	shutdownOnce sync.Once
}

// dialCDP connects to the browser-level WebSocket endpoint.
func dialCDP(ctx context.Context, wsURL string) (*cdpClient, error) {
	conn, err := cdpws.Dial(ctx, wsURL)
	if err != nil {
		return nil, err
	}
	c := &cdpClient{
		conn:    conn,
		events:  make(chan cdpEvent, eventBuffer),
		done:    make(chan struct{}),
		pending: make(map[int64]chan cdpMessage),
	}
	go c.readLoop()
	return c, nil
}

// readLoop owns the connection. It ends when the socket does — Close unblocks
// the read — and fails every waiter that is still pending.
func (c *cdpClient) readLoop() {
	for {
		raw, err := c.conn.ReadMessage(context.Background())
		if err != nil {
			c.shutdown(err)
			return
		}
		var m cdpMessage
		if err := json.Unmarshal(raw, &m); err != nil {
			// A malformed message is not a protocol state we can recover by
			// guessing; skip it. Chrome never sends one in practice.
			continue
		}
		if m.ID != nil {
			c.deliver(*m.ID, m)
			continue
		}
		if m.Method == "" {
			continue
		}
		c.pushEvent(cdpEvent{Method: m.Method, Params: m.Params, SessionID: m.SessionID})
	}
}

// deliver hands a command response to its waiter. The channel is buffered, so a
// waiter that already gave up (context expired) cannot block the reader.
func (c *cdpClient) deliver(id int64, m cdpMessage) {
	c.mu.Lock()
	ch := c.pending[id]
	c.mu.Unlock()
	if ch == nil {
		return
	}
	select {
	case ch <- m:
	default:
	}
}

// pushEvent queues an event without ever blocking the reader; a dropped event is
// counted so the evidence can mention it.
func (c *cdpClient) pushEvent(ev cdpEvent) {
	select {
	case c.events <- ev:
	default:
		c.mu.Lock()
		c.dropped++
		c.mu.Unlock()
	}
}

func (c *cdpClient) droppedEvents() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.dropped
}

// call sends one command and waits for its result, decoding it into out when out
// is not nil.
func (c *cdpClient) call(ctx context.Context, sessionID, method string, params any, out any) error {
	raw, err := c.send(ctx, sessionID, method, params)
	if err != nil {
		return err
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("%s: decode result: %w", method, err)
		}
	}
	return nil
}

// send sends one command and returns its raw result.
func (c *cdpClient) send(ctx context.Context, sessionID, method string, params any) (json.RawMessage, error) {
	id := c.newCommandID()
	ch := make(chan cdpMessage, 1)

	c.mu.Lock()
	c.pending[id] = ch
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
	}()

	envelope := map[string]any{"id": id, "method": method}
	if params != nil {
		envelope["params"] = params
	}
	if sessionID != "" {
		envelope["sessionId"] = sessionID
	}
	if err := c.conn.WriteJSON(envelope); err != nil {
		return nil, fmt.Errorf("%s: %w", method, err)
	}

	select {
	case m := <-ch:
		if m.Error != nil {
			return nil, fmt.Errorf("%s: %w", method, m.Error)
		}
		return m.Result, nil
	case <-c.done:
		return nil, fmt.Errorf("%s: %w", method, c.err())
	case <-ctx.Done():
		return nil, fmt.Errorf("%s: %w", method, ctx.Err())
	}
}

func (c *cdpClient) newCommandID() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.nextID++
	return c.nextID
}

// shutdown records why the connection ended, releases every waiter and closes
// done. It runs at most once, whichever path noticed the end first.
func (c *cdpClient) shutdown(err error) {
	c.shutdownOnce.Do(func() {
		c.mu.Lock()
		c.readErr = err
		pending := c.pending
		c.pending = make(map[int64]chan cdpMessage)
		c.mu.Unlock()
		for _, ch := range pending {
			select {
			case ch <- cdpMessage{Error: &cdpError{Message: err.Error()}}:
			default:
			}
		}
		close(c.done)
	})
}

// err is the reason the connection ended, once done is closed.
func (c *cdpClient) err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.readErr != nil {
		return c.readErr
	}
	return cdpws.ErrClosed
}

// close ends the connection. Safe to call more than once and after a read error.
func (c *cdpClient) close() {
	c.closeOnce.Do(func() { _ = c.conn.Close() })
}

var errNoSession = errors.New("browser returned no DevTools session")
