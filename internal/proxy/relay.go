package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"

	"github.com/coder/websocket"
)

// The relay: the life of one control connection between the native client
// and an upstream. It reads each side in turn and hands every message to the
// code that checks it: the hello and the welcome (handshake.go), the client's
// requests (requests.go), the upstream's responses (responses.go) and events
// (events.go, actions.go, tunnels.go), with seqs translated by seq.go.

// relay joins one native-client control connection to one upstream control connection.
type relay struct {
	up     *upstream
	client *websocket.Conn
	server *websocket.Conn
	log    *slog.Logger

	// reqs holds the client's requests that wait for a response.
	reqs pendingRequests
	// clientID is the client this connection serves, from the welcome.
	clientID atomic.Value
	// lastSeq is the seq of the last event sent to the client, for responses Prexy makes itself.
	lastSeq atomic.Int64
	// claims are the blocks the client asked to own on this connection.
	claims blockClaims

	// Server-to-client state, touched only by serverToClient.
	seqs    seqMap       // translates the upstream's seqs to the client's
	replies proxyReplies // Prexy's own requests that wait for a response
}

// closeError is a reason for Prexy to end the connection with a close status
// for the client: a hello or a welcome it can't accept, or a message that
// breaks a rule of the protocol Prexy depends on. Whoever returns one logs it.
type closeError struct {
	status websocket.StatusCode
	reason string
}

func (e *closeError) Error() string { return e.reason }

// warn logs something the upstream made Prexy drop or refuse, and note
// something Prexy allowed it. Both are limited per upstream, each on its own,
// so that a flood of one kind can't fill the log or hide the other.
//
// Every line a relay logs about a message goes through one of them: the
// upstream decides how many messages there are, and how often the client
// has to connect again. The exceptions are debug lines, which are off unless
// asked for, and the error of encode, which only a bug in Prexy causes.
func (r *relay) warn(msg string, args ...any) {
	r.up.dropLog.log(r.log.Warn, msg, append([]any{"upstream", r.up.cfg.Name}, args...)...)
}

func (r *relay) note(msg string, args ...any) {
	r.up.allowLog.log(r.log.Info, msg, append([]any{"upstream", r.up.cfg.Name}, args...)...)
}

// run relays until either side ends, then ends the other side the same way:
// a close frame is passed on, and a dropped connection is dropped, so that the
// server keeps the client for a reconnect.
func (r *relay) run(ctx context.Context) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var once sync.Once
	finish := func(from string, err error, to *websocket.Conn, other *websocket.Conn) {
		once.Do(func() {
			r.log.Debug("control connection ended", "side", from, "err", err)
			endLike(err, to)
			other.CloseNow()
			cancel()
		})
	}
	go func() {
		err := r.clientToServer(ctx)
		var ce *closeError
		if errors.As(err, &ce) {
			// Prexy ends it: the client is told why, and the upstream is dropped.
			finish("client", err, r.client, r.server)
			return
		}
		finish("client", err, r.server, r.client)
	}()
	err := r.serverToClient(ctx)
	finish("server", err, r.client, r.server)
	r.up.dropLog.flush(r.log.Warn, "log lines about dropped and refused messages were left out", "upstream", r.up.cfg.Name)
	r.up.allowLog.flush(r.log.Info, "log lines about allowed client actions were left out", "upstream", r.up.cfg.Name)
}

// endLike ends conn the way the other side ended: with the same close status,
// or abruptly if there was no close frame.
func endLike(err error, conn *websocket.Conn) {
	var end *closeError
	if errors.As(err, &end) {
		conn.Close(end.status, end.reason)
		return
	}
	var ce websocket.CloseError
	if errors.As(err, &ce) {
		switch ce.Code {
		case websocket.StatusNoStatusRcvd:
			conn.Close(websocket.StatusNormalClosure, "")
			return
		case websocket.StatusAbnormalClosure, websocket.StatusTLSHandshake:
		default:
			reason := ce.Reason
			if len(reason) > 120 {
				reason = reason[:120]
			}
			if conn.Close(ce.Code, reason) == nil {
				return
			}
		}
	}
	conn.CloseNow()
}

func (r *relay) clientToServer(ctx context.Context) error {
	first := true
	for {
		typ, data, err := r.client.Read(ctx)
		if err != nil {
			return err
		}
		if typ != websocket.MessageText {
			// Rex closes on binary control messages; let the server do it.
			if err := r.server.Write(ctx, typ, data); err != nil {
				return err
			}
			continue
		}
		if first {
			first = false
			if data, err = rewriteHello(data); err != nil {
				r.warn("refused client hello", "reason", err)
				return err
			}
		} else {
			var reply []byte
			if data, reply, err = r.rewriteRequest(data); err != nil {
				return err
			} else if reply != nil {
				if err := r.client.Write(ctx, websocket.MessageText, reply); err != nil {
					return err
				}
				continue
			}
		}
		if err := r.server.Write(ctx, websocket.MessageText, data); err != nil {
			return err
		}
	}
}

// serverMessage is a response or an event from the upstream. Messages for the
// client are rebuilt from it, so only these fields ever pass.
type serverMessage struct {
	Type    string          `json:"type"`
	ID      string          `json:"id,omitempty"`
	Seq     *int64          `json:"seq,omitempty"`
	Payload json.RawMessage `json:"payload,omitempty"`
	Error   json.RawMessage `json:"error,omitempty"`
}

// failed reports whether a response carries an error.
func (m *serverMessage) failed() bool {
	return len(m.Error) > 0 && string(m.Error) != "null"
}

// serverToClient passes nothing to the client until the upstream has sent a
// valid welcome, which must be its first message and its only welcome.
func (r *relay) serverToClient(ctx context.Context) error {
	welcomed := false
	for {
		typ, data, err := r.server.Read(ctx)
		if err != nil {
			return err
		}
		if typ != websocket.MessageText {
			continue
		}
		var out []byte
		if welcomed {
			out, err = r.fromServer(ctx, data)
		} else {
			if out, err = r.welcome(data); err != nil {
				r.warn("refused upstream welcome", "reason", err)
			}
			welcomed = true
		}
		if err != nil {
			return err
		}
		if out != nil {
			if err := r.client.Write(ctx, websocket.MessageText, out); err != nil {
				return err
			}
		}
	}
}

// fromServer handles one message after the welcome. It returns the message
// to send the client, if any, or an error that ends the connection.
func (r *relay) fromServer(ctx context.Context, data []byte) ([]byte, error) {
	var m serverMessage
	if err := decodeMessage(data, &m); err != nil {
		return r.unreadable(ctx, data, err), nil
	}
	switch m.Type {
	case "welcome":
		err := &closeError{websocket.StatusProtocolError, "the upstream sent a second welcome"}
		r.warn("refused upstream welcome", "reason", err)
		return nil, err
	case "response":
		return r.response(ctx, &m), nil
	case "event":
		return r.event(ctx, &m)
	}
	r.warn("dropped unknown message from upstream", "type", truncate(m.Type, 64))
	return nil, nil
}

// unreadable handles a message that decodeMessage did not accept. Nothing of
// it reaches the client. So that neither side waits, Prexy refuses a request
// the message makes of the client, and fails the client request it answers.
func (r *relay) unreadable(ctx context.Context, data []byte, cause error) []byte {
	r.warn("dropped malformed message from upstream", "err", cause)
	// Read leniently from here on: this only finds whom to tell.
	var m serverMessage
	if json.Unmarshal(data, &m) != nil {
		return nil
	}
	switch m.Type {
	case "event":
		// Its seq, if it has one, shows as a gap before the next event.
		r.refuseUnread(ctx, m.Payload)
	case "response":
		if _, ok := r.reqs.take(m.ID); ok {
			return r.failResponse(m.ID)
		}
	}
	return nil
}

// encode marshals a message Prexy built from values it validated. That fails
// only on a bug, and then nothing is sent.
func (r *relay) encode(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		r.log.Error("could not encode a message", "upstream", r.up.cfg.Name, "err", err)
		return nil
	}
	return b
}

// truncate shortens a string from the upstream for the log.
func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

func (r *relay) me() string {
	id, _ := r.clientID.Load().(string)
	return id
}
