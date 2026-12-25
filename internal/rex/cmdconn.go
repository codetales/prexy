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
		c.waitErr = cmd.Wait()
		close(c.exited)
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
		return fmt.Errorf("%s: %v", c.name, c.waitErr)
	}
	return fmt.Errorf("%s: %v: %s", c.name, c.waitErr, msg)
}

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
		pgid := c.cmd.Process.Pid
		syscall.Kill(-pgid, syscall.SIGTERM)
		go func() {
			select {
			case <-c.exited:
			case <-time.After(5 * time.Second):
				syscall.Kill(-pgid, syscall.SIGKILL)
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

// limitedBuffer keeps the first stderrLimit bytes written to it.
type limitedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if room := stderrLimit - b.buf.Len(); room > 0 {
		if len(p) > room {
			b.buf.Write(p[:room])
		} else {
			b.buf.Write(p)
		}
	}
	return len(p), nil
}

func (b *limitedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
