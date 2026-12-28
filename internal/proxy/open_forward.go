package proxy

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/codetales/prexy/internal/config"
)

type forwardKey struct {
	up   *config.Upstream
	port uint16
}

type liveForward struct {
	addr netip.AddrPort
	ctx  context.Context
}

func (u *upstream) startLocalForwards(ctx context.Context, wg *sync.WaitGroup, endpoint string) {
	if len(u.cfg.LocalForwards) == 0 {
		return
	}
	bin, err := exec.LookPath("rex")
	if err != nil {
		u.log.Error("local forwarding needs the rex CLI on PATH", "upstream", u.cfg.Name, "err", err)
		return
	}
	for _, port := range u.cfg.LocalForwards {
		wg.Add(1)
		go func() {
			defer wg.Done()
			u.keepLocalForward(ctx, bin, endpoint, port)
		}()
	}
}

func (u *upstream) keepLocalForward(ctx context.Context, bin, endpoint string, port uint16) {
	backoff := 2 * time.Second
	var logs logLimiter
	for ctx.Err() == nil {
		start := time.Now()
		err := u.runLocalForward(ctx, bin, endpoint, port)
		if ctx.Err() != nil {
			return
		}
		if time.Since(start) > time.Minute {
			backoff = 2 * time.Second
		}
		// The CLI's output can contain text from the upstream; log only the
		// local process status and the port selected in the configuration.
		logs.log(u.log.Warn, "local forward exited; restarting", "upstream", u.cfg.Name, "remote_port", port, "err", err, "in", backoff)
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, time.Minute)
	}
}

func (u *upstream) runLocalForward(ctx context.Context, bin, endpoint string, port uint16) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	key := forwardKey{u.cfg, port}
	defer u.auth.forwards.Delete(key)
	const bind = "127.0.0.1"
	cmd := exec.CommandContext(ctx, bin, "--autostart=false", "--color=never", "-S", endpoint,
		"forward", "open", "--url-only", "--bind", bind, "--port", "0",
		"http://localhost:"+strconv.Itoa(int(port)))
	cmd.Env = slices.DeleteFunc(cmd.Environ(), func(env string) bool {
		name, _, _ := strings.Cut(env, "=")
		switch name {
		case "REX_BLOCK", "REX_SESSION", "REX_SERVER", "REX_CLIENT":
			return true
		}
		return false
	})
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 5 * time.Second
	var outputErr error
	cmd.Stdout = &forwardOutput{ready: func(line string) {
		address, ok := strings.CutPrefix(line, "http://")
		address = strings.TrimSuffix(address, "/")
		host, textPort, err := net.SplitHostPort(address)
		n, portErr := strconv.ParseUint(textPort, 10, 16)
		if !ok || err != nil || portErr != nil || n == 0 || (host != "localhost" && host != bind) {
			outputErr = errors.New("rex did not report a valid local forward address")
			cancel()
			return
		}
		// --url-only prints "localhost" for the local port. Use the
		// numeric address that we gave --bind for delivery.
		addr := netip.AddrPortFrom(netip.MustParseAddr(bind), uint16(n))
		u.auth.forwards.Store(key, liveForward{addr: addr, ctx: ctx})
		// Each locally configured forward reports readiness once per
		// process. The supervisor backs off on repeated exits.
		u.log.Info("local forward ready", "upstream", u.cfg.Name, "remote_port", port, "listen", addr)
	}}
	err := cmd.Run()
	if outputErr != nil {
		return outputErr
	}
	return err
}

// forwardOutput consumes the one readiness line from rex forward open and
// discards any subsequent output. Bound buffering even for a broken CLI.
type forwardOutput struct {
	ready func(string)
	line  []byte
}

func (o *forwardOutput) Write(p []byte) (int, error) {
	if o.ready == nil {
		return len(p), nil
	}
	line, _, complete := strings.Cut(string(p), "\n")
	if len(o.line)+len(line) > 128 {
		o.ready("")
		o.ready = nil
	} else {
		o.line = append(o.line, line...)
		if complete {
			o.ready(string(o.line))
			o.ready = nil
		}
	}
	return len(p), nil
}
