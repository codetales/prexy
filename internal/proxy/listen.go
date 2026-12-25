package proxy

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

// socketUmask is the file mode creation mask under which a Unix socket is
// bound, so that it is created with mode 0600 and only this user can ever
// connect. Setting the mode after binding would leave a moment in which the
// socket has the mode the process's own mask gives it.
const socketUmask = 0o177

// umaskMu serializes listen's changes of the process's file mode creation mask.
var umaskMu sync.Mutex

// listen opens a TCP or Unix-socket listener. A Unix socket's directory is
// created private (0700) if missing, and the socket itself is created 0600,
// so only this user can connect. A socket file left behind by a crash is
// replaced; one that still answers means prexy is already running.
//
// The mask that makes the socket private belongs to the whole process, and
// is set only while the socket is bound. Run therefore opens every listener
// before it serves any: nothing else of prexy runs yet that could create a
// file or start a process, which would inherit the mask, in that time.
func listen(network, addr string) (net.Listener, error) {
	if network != "unix" {
		return net.Listen(network, addr)
	}
	if err := os.MkdirAll(filepath.Dir(addr), 0o700); err != nil {
		return nil, err
	}
	if fi, err := os.Lstat(addr); err == nil {
		if fi.Mode().Type() != fs.ModeSocket {
			return nil, fmt.Errorf("%s exists and is not a socket", addr)
		}
		if c, err := net.DialTimeout("unix", addr, time.Second); err == nil {
			c.Close()
			return nil, fmt.Errorf("%s is in use: is prexy already running?", addr)
		}
		if err := os.Remove(addr); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	umaskMu.Lock()
	old := syscall.Umask(socketUmask)
	ln, err := net.Listen("unix", addr)
	syscall.Umask(old)
	umaskMu.Unlock()
	if err != nil {
		return nil, err
	}
	// Don't take the mode on trust: a system that ignored the mask would
	// leave the socket open to others. Lstat, so a link is never followed.
	if fi, err := os.Lstat(addr); err != nil || fi.Mode().Type() != fs.ModeSocket || fi.Mode().Perm()&0o077 != 0 {
		ln.Close()
		if err == nil {
			err = fmt.Errorf("%s was created with mode %v, and must be a socket only this user can use", addr, fi.Mode())
		}
		return nil, err
	}
	return ln, nil
}

// sharedDir returns the mode of dir if users other than its owner can write
// to it, and "" otherwise. In such a directory another user can remove or
// replace a socket, unless the directory is sticky, and can always put one
// there before prexy does.
func sharedDir(dir string) string {
	fi, err := os.Stat(dir)
	if err != nil || fi.Mode().Perm()&0o022 == 0 {
		return ""
	}
	return fi.Mode().String()
}
