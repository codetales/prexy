package proxy

import (
	"io"
	"log/slog"
	"testing"
)

func testRelay(t testing.TB) *relay {
	auth, cfg, _ := newTestAuth(t, "session.select")
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	return &relay{up: &upstream{cfg: cfg, auth: auth, log: log}, log: log}
}
