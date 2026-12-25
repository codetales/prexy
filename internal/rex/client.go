package rex

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"sync"

	"github.com/coder/websocket"
)

// Error is a Rex error object.
type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Status  int    `json:"status,omitempty"`
}

func (e *Error) Error() string { return fmt.Sprintf("%s: %s", e.Code, e.Message) }

// Message is a control message in either direction, as this package's Client
// reads it. Only the fields prexy uses are named. The relay does not use it:
// it decodes each message strictly and rebuilds what it passes on.
type Message struct {
	Type    string          `json:"type"`
	ID      string          `json:"id,omitempty"`
	Seq     *int64          `json:"seq,omitempty"`
	Method  string          `json:"method,omitempty"`
	Payload json.RawMessage `json:"payload,omitempty"`
	Error   *Error          `json:"error,omitempty"`
}

// Event is the payload of an event message.
type Event struct {
	Type    string          `json:"type"`
	Payload json.RawMessage `json:"payload,omitempty"`
}

// Welcome holds the welcome fields prexy reads.
type Welcome struct {
	Type        string `json:"type"`
	Protocol    string `json:"protocol"`
	APIRevision int    `json:"api_revision"`
	Client      *struct {
		ID             string `json:"id"`
		ReconnectToken string `json:"reconnect_token"`
		Resumed        bool   `json:"resumed"`
	} `json:"client"`
}

// ClientInfo describes a connecting program in a hello.
type ClientInfo struct {
	Kind     string `json:"kind,omitempty"`
	Platform string `json:"platform,omitempty"`
	Name     string `json:"name,omitempty"`
	Version  string `json:"version,omitempty"`
}

// Hello is the first message a client sends.
type Hello struct {
	Type           string      `json:"type"`
	APIRevision    int         `json:"api_revision"`
	APIMinRevision int         `json:"api_min_revision,omitempty"`
	ReconnectToken string      `json:"reconnect_token,omitempty"`
	Client         *ClientInfo `json:"client,omitempty"`
}

// Client is a minimal control-connection client: it sends requests, matches
// responses by id, and delivers events on a channel.
type Client struct {
	Conn    *websocket.Conn
	Welcome Welcome
	Events  chan Message

	mu      sync.Mutex
	next    int
	pending map[string]chan Message
	done    chan struct{}
	err     error

	// closed is closed by Close and CloseNow, so that the reader stops even
	// while nobody takes its events.
	closed    chan struct{}
	closeOnce sync.Once
}

// eventBuffer is how many events wait in Events before the reader blocks.
// The server decides how many it sends and how large each is, up to the
// connection's read limit, so the buffer is small.
const eventBuffer = 16

// Handshake sends hello on an open control connection, reads the welcome and
// starts the reader. Events beyond the channel's buffer block the reader
// until they are taken or the Client is closed.
//
// The welcome must settle on APIRevision: every caller reads the server's
// answers as that revision's shapes. Messages are decoded with encoding/json
// alone, which takes the last of repeated keys and matches names without
// regard to case. That is enough here because this client is the only reader
// of what it receives; callers that act on a payload from an untrusted server
// decode it strictly themselves.
func Handshake(ctx context.Context, conn *websocket.Conn, hello Hello) (*Client, error) {
	hello.Type = "hello"
	b, _ := json.Marshal(hello)
	if err := conn.Write(ctx, websocket.MessageText, b); err != nil {
		return nil, err
	}
	_, data, err := conn.Read(ctx)
	if err != nil {
		return nil, err
	}
	c := &Client{
		Conn: conn, Events: make(chan Message, eventBuffer), pending: map[string]chan Message{},
		done: make(chan struct{}), closed: make(chan struct{}),
	}
	if err := json.Unmarshal(data, &c.Welcome); err != nil {
		return nil, err
	}
	if c.Welcome.Type != "welcome" || c.Welcome.Protocol != ControlSubprotocol {
		return nil, fmt.Errorf("unexpected first message %q", data[:min(len(data), 200)])
	}
	if c.Welcome.APIRevision != APIRevision {
		return nil, fmt.Errorf("the server settled on API revision %d, and prexy needs %d", c.Welcome.APIRevision, APIRevision)
	}
	go c.read()
	return c, nil
}

// read delivers messages until the connection ends, the Client is closed, or
// the server sends a message that doesn't decode. Reading stops there, and
// every waiting and later call fails: the message may have been an answer or
// an event, so skipping it would leave a caller waiting, or unaware of a
// change.
func (c *Client) read() {
	defer close(c.done)
	defer close(c.Events)
	fail := func(err error) {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.err = err
		for id, ch := range c.pending {
			close(ch)
			delete(c.pending, id)
		}
	}
	for {
		_, data, err := c.Conn.Read(context.Background())
		var m Message
		if err == nil {
			if err = json.Unmarshal(data, &m); err != nil {
				err = fmt.Errorf("undecodable message: %w", err)
			}
		}
		if err != nil {
			fail(err)
			return
		}
		switch m.Type {
		case "response":
			c.mu.Lock()
			ch := c.pending[m.ID]
			delete(c.pending, m.ID)
			c.mu.Unlock()
			if ch != nil {
				ch <- m
			}
		case "event":
			select {
			case c.Events <- m:
			case <-c.closed:
				// Nobody takes events any more: don't wait for room.
				fail(errClosed)
				return
			}
		}
	}
}

var errClosed = errors.New("connection closed")

// Done is closed when the connection's reader stops.
func (c *Client) Done() <-chan struct{} { return c.done }

// Call sends a request and waits for its response. A Rex error is returned as *Error.
func (c *Client) Call(ctx context.Context, method string, payload any) (json.RawMessage, error) {
	m, err := c.CallMessage(ctx, method, payload)
	if err != nil {
		return nil, err
	}
	if m.Error != nil {
		return nil, m.Error
	}
	return m.Payload, nil
}

// CallMessage is Call returning the whole response message.
func (c *Client) CallMessage(ctx context.Context, method string, payload any) (Message, error) {
	ch := make(chan Message, 1)
	c.mu.Lock()
	if c.err != nil {
		err := c.err
		c.mu.Unlock()
		return Message{}, err
	}
	c.next++
	id := strconv.Itoa(c.next)
	c.pending[id] = ch
	c.mu.Unlock()

	req := map[string]any{"type": "request", "id": id, "method": method}
	if payload != nil {
		req["payload"] = payload
	}
	b, err := json.Marshal(req)
	if err != nil {
		return Message{}, err
	}
	if err := c.Conn.Write(ctx, websocket.MessageText, b); err != nil {
		return Message{}, err
	}
	select {
	case m, ok := <-ch:
		if !ok {
			return Message{}, errClosed
		}
		return m, nil
	case <-ctx.Done():
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
		return Message{}, ctx.Err()
	}
}

// Close ends the connection with a normal close frame, so that the server
// forgets the client at once. It does not wait for the server's answer: the
// close handshake runs in the background, where an untrusted server that
// never answers holds only the connection and its reader, for the few
// seconds the WebSocket library waits before it drops the connection. A
// reader that waits to hand over an event stops at once.
func (c *Client) Close() {
	c.closeOnce.Do(func() {
		close(c.closed)
		go c.Conn.Close(websocket.StatusNormalClosure, "")
	})
}

// CloseNow drops the connection without a close frame, which stops the reader.
func (c *Client) CloseNow() {
	c.closeOnce.Do(func() { close(c.closed) })
	c.Conn.CloseNow()
}
