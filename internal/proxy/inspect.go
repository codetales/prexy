package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/codetales/prexy/internal/rex"
)

// serverInspector implements Inspector by opening a short-lived control
// connection of prexy's own to the upstream for each query. Queries happen
// only when an upstream asks for a permitted action, so they are rare.
type serverInspector struct {
	servers map[string]*rex.Server
	version string
}

func (si *serverInspector) withClient(ctx context.Context, upstream string, fn func(c *rex.Client) error) error {
	srv := si.servers[upstream]
	if srv == nil {
		return fmt.Errorf("unknown upstream %q", upstream)
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	conn, err := srv.DialControl(ctx, false)
	if err != nil {
		return err
	}
	c, err := rex.Handshake(ctx, conn, rex.Hello{
		APIRevision: rex.APIRevision, APIMinRevision: rex.APIRevision,
		Client: &rex.ClientInfo{Kind: "other", Name: "prexy", Version: si.version},
	})
	if err != nil {
		conn.CloseNow()
		return err
	}
	defer c.Close()
	// Drain events so the reader never blocks.
	go func() {
		for range c.Events {
		}
	}()
	return fn(c)
}

func (si *serverInspector) Sessions(ctx context.Context, upstream string) ([]string, error) {
	var ids []string
	err := si.withClient(ctx, upstream, func(c *rex.Client) error {
		res, err := c.Call(ctx, "session.list", nil)
		if err != nil {
			return err
		}
		var r struct {
			Sessions []struct {
				SessionID string `json:"session_id"`
			} `json:"sessions"`
		}
		if err := json.Unmarshal(res, &r); err != nil {
			return err
		}
		for _, s := range r.Sessions {
			ids = append(ids, s.SessionID)
		}
		return nil
	})
	return ids, err
}

func (si *serverInspector) Windows(ctx context.Context, upstream, sessionID string) ([]string, error) {
	var ids []string
	err := si.withClient(ctx, upstream, func(c *rex.Client) error {
		if _, err := c.Call(ctx, "session.attach_all", map[string]string{"event_scope": "session"}); err != nil {
			return err
		}
		res, err := c.Call(ctx, "session.view", map[string]string{"session_id": sessionID})
		if err != nil {
			return err
		}
		var r struct {
			Windows []struct {
				WindowID string `json:"window_id"`
			} `json:"windows"`
		}
		if err := json.Unmarshal(res, &r); err != nil {
			return err
		}
		for _, w := range r.Windows {
			ids = append(ids, w.WindowID)
		}
		return nil
	})
	return ids, err
}

func (si *serverInspector) Blocks(ctx context.Context, upstream, sessionID string) ([]string, error) {
	var ids []string
	err := si.withClient(ctx, upstream, func(c *rex.Client) error {
		if _, err := c.Call(ctx, "session.attach_all", map[string]string{"event_scope": "session"}); err != nil {
			return err
		}
		res, err := c.Call(ctx, "session.list_blocks", map[string]string{"session_id": sessionID})
		if err != nil {
			return err
		}
		var r struct {
			Blocks []struct {
				BlockID string `json:"block_id"`
			} `json:"blocks"`
		}
		if err := json.Unmarshal(res, &r); err != nil {
			return err
		}
		for _, b := range r.Blocks {
			ids = append(ids, b.BlockID)
		}
		return nil
	})
	return ids, err
}
