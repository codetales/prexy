//go:build unix

package rex

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/codetales/prexy/internal/config"
)

// probeTimeout bounds asking a server for its socket.
const probeTimeout = 10 * time.Second

// probeOutputLimit bounds what is read of the answer, which is about 1 KiB.
const probeOutputLimit = 64 << 10

// remote reaches a server on another machine through a command that runs
// programs there, such as `ssh host` or `sbx exec box`. Each connection is
// that command followed by `socat STDIO UNIX-CONNECT:<socket>`. The socket
// is the configured one, or the one the `rex` there reports.
type remote struct {
	// via runs what follows it on the server's machine.
	via []string
	// rex and socat are the programs to run there. Empty means the one of
	// that name on the PATH there.
	rex, socat string
	// fixed says that path was configured and is never asked for.
	fixed bool
	// privateDir, if set, is created for this user before via runs.
	privateDir string

	mu        sync.Mutex
	path      string // the socket; empty until known
	probing   *probe // the question in flight, if any
	onResolve func(argv []string)
}

// probe is one question to a server for its socket.
type probe struct {
	done chan struct{}
	path string
	err  error
}

func (r *remote) dial(ctx context.Context) (net.Conn, error) {
	if r.privateDir != "" {
		if err := os.MkdirAll(r.privateDir, 0o700); err != nil {
			return nil, err
		}
	}
	path, err := r.socket(ctx)
	if err != nil {
		return nil, err
	}
	c, err := DialCommand(ctx, r.bridge(path))
	if err != nil {
		return nil, err
	}
	return &remoteConn{Conn: c, r: r, path: path}, nil
}

// bridge returns the command that carries one connection to the socket.
func (r *remote) bridge(path string) []string {
	return append(slices.Clone(r.via), orDefault(r.socat, "socat"), "STDIO", "UNIX-CONNECT:"+path)
}

// socket returns the server's socket, asking for it if it isn't known. The
// question outlives a caller that gives up, and callers share one question:
// a slow first connection to an upstream then still leaves the answer for the next.
func (r *remote) socket(ctx context.Context) (string, error) {
	r.mu.Lock()
	if r.path != "" {
		defer r.mu.Unlock()
		return r.path, nil
	}
	p := r.probing
	if p == nil {
		p = &probe{done: make(chan struct{})}
		r.probing = p
		go func() {
			p.path, p.err = r.ask()
			r.mu.Lock()
			r.probing = nil
			fn := r.onResolve
			if p.err == nil {
				r.path = p.path
			}
			r.mu.Unlock()
			if p.err == nil && fn != nil {
				fn(r.bridge(p.path))
			}
			close(p.done)
		}()
	}
	r.mu.Unlock()
	select {
	case <-p.done:
		return p.path, p.err
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

// forget drops a socket that was asked for, after a connection to it failed:
// the server may have been started again on another one.
func (r *remote) forget(path string) {
	r.mu.Lock()
	if !r.fixed && r.path == path {
		r.path = ""
	}
	r.mu.Unlock()
}

// ask runs `rex whoami` on the server's machine and returns the socket it
// names. --autostart=false keeps the question from starting a server. The
// answer comes from the untrusted side, so only a plain path is accepted.
func (r *remote) ask() (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
	defer cancel()
	argv := append(slices.Clone(r.via), orDefault(r.rex, "rex"), "--autostart=false", "whoami", "--json")
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	out := &limitedBuffer{limit: probeOutputLimit}
	stderr := &limitedBuffer{}
	cmd.Stdout, cmd.Stderr = out, stderr
	// Its own process group, so a timeout ends the command's children too.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = time.Second
	fail := func(why string) (string, error) {
		return "", fmt.Errorf("asking for the server's socket with `%s`: %s (set rex_path if rex is not on the PATH there, or socket to skip the question)", strings.Join(argv, " "), why)
	}
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return fail(fmt.Sprintf("no answer within %v", probeTimeout))
		}
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			return fail(fmt.Sprintf("%v: %s", err, msg))
		}
		return fail(err.Error())
	}
	if out.dropped {
		return fail("the answer is too long")
	}
	var who struct {
		Endpoint string `json:"endpoint"`
	}
	if err := json.Unmarshal([]byte(out.String()), &who); err != nil {
		return fail("the answer is not JSON")
	}
	path, ok := strings.CutPrefix(who.Endpoint, "unix://")
	if !ok {
		return fail("the server there is not on a Unix socket")
	}
	if err := config.CheckSocketPath(path); err != nil {
		return fail(err.Error())
	}
	return path, nil
}

func orDefault(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// remoteConn is a connection to a socket that the server was asked for.
type remoteConn struct {
	net.Conn
	r    *remote
	path string
}

func (c *remoteConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.failed(err)
	return n, err
}

func (c *remoteConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.failed(err)
	return n, err
}

// failed has the socket asked for again once the command to it has failed.
func (c *remoteConn) failed(err error) {
	var ce *commandError
	if errors.As(err, &ce) {
		c.r.forget(c.path)
	}
}
