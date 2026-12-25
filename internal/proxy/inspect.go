package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/codetales/prexy/internal/rex"
)

// maxListedIDs bounds the sessions, windows or blocks in one answer to a
// query. A longer list is refused whole, like a malformed one: a list cut
// short would make something that exists look absent. It is the limit the
// SSH agent watcher puts on a session snapshot, and far more than a host a
// person works on holds.
const maxListedIDs = maxSnapshotSessions

// errTooLong is the error of a list longer than maxListedIDs.
var errTooLong = errors.New("list too long")

// serverInspector implements Inspector by opening a short-lived control
// connection of prexy's own to the upstream for each query. Queries happen
// only when an upstream asks for a permitted action, so they are rare.
//
// The answers come from the upstream, so each is read strictly, as a whole:
// one that is malformed, lists an ID that isn't one, lists an ID twice or is
// longer than maxListedIDs is an error, never a shorter list.
type serverInspector struct {
	servers map[string]*rex.Server
	version string
}

// maxOwnMessageBytes bounds a message on a connection of prexy's own: the
// inspector's queries and the SSH agent session watch. It is the most a Rex
// server sends in one message (limits.max_message_bytes in its welcome), a
// quarter of what the relay accepts. Measured against Rex, session.list and
// session.attach_all answer with about 60 bytes and the label per session,
// session.view with about 750 bytes per window and session.list_blocks with
// about 300 bytes per block, so a list of maxListedIDs fits several times.
const maxOwnMessageBytes = 1 << 20

// queryTimeout bounds one query, whatever the caller's context allows.
const queryTimeout = 5 * time.Second

func (si *serverInspector) withClient(ctx context.Context, upstream string, fn func(ctx context.Context, c *rex.Client) error) error {
	srv := si.servers[upstream]
	if srv == nil {
		return fmt.Errorf("unknown upstream %q", upstream)
	}
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	conn, err := srv.DialControl(ctx, false)
	if err != nil {
		// No connection: the host is off, asleep or unreachable, or its
		// command failed. Past this point a server has answered. This is
		// also the error when the caller's time ran out during the dial:
		// only the caller knows how much time the host had, see
		// Authorizer.peers.
		return fmt.Errorf("%w: %v", ErrUnreachable, err)
	}
	conn.SetReadLimit(maxOwnMessageBytes)
	c, err := rex.Handshake(ctx, conn, rex.Hello{
		APIRevision: rex.APIRevision, APIMinRevision: rex.APIRevision,
		Client: &rex.ClientInfo{Kind: "other", Name: "prexy", Version: si.version},
	})
	if err != nil {
		conn.CloseNow()
		return err
	}
	// Drain events so the reader never blocks.
	go func() {
		for range c.Events {
		}
	}()
	if err := fn(ctx, c); err != nil {
		// No goodbye for a server that didn't answer properly.
		c.CloseNow()
		return err
	}
	// Close never waits for the server's answer: a server that ignores the
	// close frame must not hold up the decision, or use up its time.
	c.Close()
	return nil
}

// checkIDs returns a list of IDs from the upstream if all of it is valid:
// its length, that each is an ID of the given kind, and that none is listed
// twice.
func checkIDs(ids []string, kind string) ([]string, error) {
	if len(ids) > maxListedIDs {
		return nil, fmt.Errorf("%w: more than %d %ss", errTooLong, maxListedIDs, kind)
	}
	seen := make(map[string]bool, len(ids))
	for i, id := range ids {
		if err := checkID(id, kind); err != nil {
			return nil, fmt.Errorf("%ss[%d]: %w", kind, i, err)
		}
		if seen[id] {
			return nil, fmt.Errorf("%ss[%d]: listed twice", kind, i)
		}
		seen[id] = true
	}
	return ids, nil
}

// decodeSessionList returns the session IDs of a session.list or
// session.attach_all result, or an error unless all of it is valid: the
// upstream's sessions are then unknown, which is not the same as there being
// none.
func decodeSessionList(res json.RawMessage) ([]string, error) {
	var list struct {
		Sessions []struct {
			SessionID string `json:"session_id"`
		} `json:"sessions"`
	}
	if err := decodeMessage(res, &list); err != nil {
		return nil, err
	}
	if list.Sessions == nil {
		return nil, errors.New("no sessions list")
	}
	ids := make([]string, 0, min(len(list.Sessions), maxListedIDs+1))
	for _, s := range list.Sessions[:min(len(list.Sessions), maxListedIDs+1)] {
		ids = append(ids, s.SessionID)
	}
	return checkIDs(ids, "session")
}

// decodeWindowList returns the window IDs of a session.view result.
func decodeWindowList(res json.RawMessage) ([]string, error) {
	var view struct {
		Windows []struct {
			WindowID string `json:"window_id"`
		} `json:"windows"`
	}
	if err := decodeMessage(res, &view); err != nil {
		return nil, err
	}
	ids := make([]string, 0, min(len(view.Windows), maxListedIDs+1))
	for _, w := range view.Windows[:min(len(view.Windows), maxListedIDs+1)] {
		ids = append(ids, w.WindowID)
	}
	return checkIDs(ids, "window")
}

// decodeBlockList returns the block IDs of a session.list_blocks result.
func decodeBlockList(res json.RawMessage) ([]string, error) {
	var list struct {
		Blocks []struct {
			BlockID string `json:"block_id"`
		} `json:"blocks"`
	}
	if err := decodeMessage(res, &list); err != nil {
		return nil, err
	}
	ids := make([]string, 0, min(len(list.Blocks), maxListedIDs+1))
	for _, b := range list.Blocks[:min(len(list.Blocks), maxListedIDs+1)] {
		ids = append(ids, b.BlockID)
	}
	return checkIDs(ids, "block")
}

// list calls method on the upstream and decodes its result.
func (si *serverInspector) list(ctx context.Context, upstream, method string, payload any, attach bool, decode func(json.RawMessage) ([]string, error)) ([]string, error) {
	var ids []string
	err := si.withClient(ctx, upstream, func(ctx context.Context, c *rex.Client) error {
		if attach {
			if _, err := c.Call(ctx, "session.attach_all", map[string]string{"event_scope": "session"}); err != nil {
				return err
			}
		}
		res, err := c.Call(ctx, method, payload)
		if err != nil {
			return err
		}
		if ids, err = decode(res); err != nil {
			return fmt.Errorf("invalid %s result: %w", method, err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return ids, nil
}

func (si *serverInspector) Sessions(ctx context.Context, upstream string) ([]string, error) {
	return si.list(ctx, upstream, "session.list", nil, false, decodeSessionList)
}

func (si *serverInspector) Windows(ctx context.Context, upstream, sessionID string) ([]string, error) {
	return si.list(ctx, upstream, "session.view", map[string]string{"session_id": sessionID}, true, decodeWindowList)
}

func (si *serverInspector) Blocks(ctx context.Context, upstream, sessionID string) ([]string, error) {
	return si.list(ctx, upstream, "session.list_blocks", map[string]string{"session_id": sessionID}, true, decodeBlockList)
}
