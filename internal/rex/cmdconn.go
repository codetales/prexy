//go:build unix

package rex

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"
)

// stderrLimit bounds how much of a command's stderr is kept for error messages.
const stderrLimit = 2048

// DialCommand starts argv and returns its stdin and stdout as a connection,
// such as `sbx exec box socat STDIO UNIX-CONNECT:/path` or `ssh host socat ...`.
// Each call starts a new process; closing the connection ends it.
func DialCommand(ctx context.Context, argv []string) (net.Conn, error) {
	if len(argv) == 0 {
		return nil, errors.New("empty command")
	}
	inR, inW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		inR.Close()
		inW.Close()
		return nil, err
	}
	c := &cmdConn{in: inW, out: outR, name: argv[0], exited: make(chan struct{})}
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = inR, outW, &c.stderr
	// Its own process group, so closing ends the command's children too.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	err = cmd.Start()
	inR.Close()
	outW.Close()
	if err != nil {
		inW.Close()
		outR.Close()
		return nil, err
	}
	c.cmd = cmd
	go func() {
		err := cmd.Wait()
		c.reaped.Lock()
		c.waitErr = err
		close(c.exited)
		c.reaped.Unlock()
	}()
	if ctx.Err() != nil {
		c.Close()
		return nil, ctx.Err()
	}
	return c, nil
}

type cmdConn struct {
	cmd     *exec.Cmd
	in      *os.File // the command's stdin
	out     *os.File // the command's stdout
	name    string
	stderr  limitedBuffer
	exited  chan struct{}
	waitErr error
	once    sync.Once
	// reaped is held while exited is closed and while the command's process
	// group is signaled, so that no signal is sent once Wait has returned.
	reaped sync.Mutex
}

// killGroup signals a process group. Tests replace it.
var killGroup = func(pgid int, sig syscall.Signal) { syscall.Kill(-pgid, sig) }

// signal sends sig to the command's process group, unless the command has
// been waited for. From then on its process ID, which is also the group's,
// is free for the system to give to another process, and the signal could
// reach a group that has nothing to do with Prexy.
func (c *cmdConn) signal(sig syscall.Signal) {
	c.reaped.Lock()
	defer c.reaped.Unlock()
	select {
	case <-c.exited:
	default:
		killGroup(c.cmd.Process.Pid, sig)
	}
}

func (c *cmdConn) Read(p []byte) (int, error) {
	n, err := c.out.Read(p)
	if err == io.EOF {
		err = c.ended(err)
	}
	return n, err
}

// ended returns the command's failure with its stderr, so logs say why, if
// the command ended that way, and err otherwise.
func (c *cmdConn) ended(err error) error {
	select {
	case <-c.exited:
	case <-time.After(time.Second):
	}
	select {
	case <-c.exited:
		if c.waitErr != nil {
			return c.failure()
		}
	default:
	}
	return err
}

func (c *cmdConn) failure() error {
	msg := strings.TrimSpace(c.stderr.String())
	if msg == "" {
		return &commandError{fmt.Sprintf("%s: %v", c.name, c.waitErr)}
	}
	return &commandError{fmt.Sprintf("%s: %v: %s", c.name, c.waitErr, msg)}
}

// commandError says that a connection's command ended with a failure.
type commandError struct{ msg string }

func (e *commandError) Error() string { return e.msg }

func (c *cmdConn) Write(p []byte) (int, error) {
	n, err := c.in.Write(p)
	if errors.Is(err, syscall.EPIPE) {
		// The command ended before it read this.
		err = c.ended(err)
	}
	return n, err
}

// Close ends the stream at once, without a protocol goodbye: the server sees
// the connection drop, as it would if the network went away.
func (c *cmdConn) Close() error {
	c.once.Do(func() {
		c.in.Close()
		c.out.Close()
		c.signal(syscall.SIGTERM)
		go func() {
			select {
			case <-c.exited:
			case <-time.After(5 * time.Second):
				c.signal(syscall.SIGKILL)
			}
		}()
	})
	return nil
}

func (c *cmdConn) LocalAddr() net.Addr  { return cmdAddr(c.name) }
func (c *cmdConn) RemoteAddr() net.Addr { return cmdAddr(c.name) }

func (c *cmdConn) SetDeadline(t time.Time) error {
	return errors.Join(c.in.SetWriteDeadline(t), c.out.SetReadDeadline(t))
}
func (c *cmdConn) SetReadDeadline(t time.Time) error  { return c.out.SetReadDeadline(t) }
func (c *cmdConn) SetWriteDeadline(t time.Time) error { return c.in.SetWriteDeadline(t) }

type cmdAddr string

func (a cmdAddr) Network() string { return "exec" }
func (a cmdAddr) String() string  { return string(a) }

// limitedBuffer keeps the first limit bytes written to it, or the first
// stderrLimit if limit is zero.
type limitedBuffer struct {
	mu    sync.Mutex
	buf   bytes.Buffer
	limit int
	// dropped says that more was written than is kept.
	dropped bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	limit := b.limit
	if limit == 0 {
		limit = stderrLimit
	}
	room := limit - b.buf.Len()
	if len(p) > room {
		b.dropped = true
		b.buf.Write(p[:room])
	} else {
		b.buf.Write(p)
	}
	return len(p), nil
}

func (b *limitedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
