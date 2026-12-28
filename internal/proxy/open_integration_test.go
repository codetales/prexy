package proxy_test

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/codetales/prexy/internal/config"
	"github.com/codetales/prexy/internal/rex"
)

func TestOpenThroughLocalForward(t *testing.T) {
	service := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "upstream service: "+r.URL.RequestURI())
	}))
	t.Cleanup(service.Close)
	port := service.Listener.Addr().(*net.TCPAddr).Port

	// The test harness may provide the Rex binary outside PATH.
	rexBin, err := filepath.Abs(rexBinary(t))
	if err != nil {
		t.Fatal(err)
	}
	shims := t.TempDir()
	if err := os.Symlink(rexBin, filepath.Join(shims, "rex")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", shims+string(os.PathListSeparator)+os.Getenv("PATH"))

	s := startRex(t, "open", "")
	a := agent(t, s)
	sid, _, block := newSession(t, a, "open")
	logs := &logBuffer{}
	var localAddr string
	t.Cleanup(func() {
		if localAddr == "" {
			return
		}
		if c, err := net.DialTimeout("tcp", localAddr, time.Second); err == nil {
			c.Close()
			t.Errorf("local forward %s stayed open after Prexy stopped", localAddr)
		}
	})
	socket := runPrexy(t, config.Upstream{
		Name:          "open",
		Endpoint:      "unix://" + s.sock,
		LocalForwards: []uint16{uint16(port)},
		Open: &config.OpenPolicy{
			Localhost: map[string][]uint16{"http": {uint16(port)}},
			File:      true,
		},
	}, logs)
	app, rec := connect(t, rex.NewServer(config.Endpoint{Scheme: "unix", Path: socket}),
		rex.Hello{APIRevision: 31, Client: &rex.ClientInfo{Kind: "app", Name: "open recorder"}})

	for deadline := time.Now().Add(5 * time.Second); !strings.Contains(logs.String(), "local forward ready"); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("local forward did not become ready")
		}
	}
	open := func(target string) {
		t.Helper()
		cmd := exec.CommandContext(ctx(t), rexBin, "--autostart=false", "-S", "unix://"+s.sock,
			"-C", app.Welcome.Client.ID, "open", target)
		cmd.Env = append(cmd.Environ(), "REX_SESSION="+sid, "REX_BLOCK="+block)
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("rex open: %v\n%s", err, b)
		}
	}
	const suffix = "/dashboard?code=forwarded#return"
	open("http://localhost:" + strconv.Itoa(port) + suffix)
	open("/etc/hosts")

	events := rec.waitFor(t, "client_perform_requested", 2)
	var e struct {
		Args struct {
			URL string `json:"url"`
		} `json:"args"`
	}
	if err := json.Unmarshal(events[0], &e); err != nil {
		t.Fatal(err)
	}
	forwarded, err := url.Parse(e.Args.URL)
	if err != nil || forwarded.Hostname() != "127.0.0.1" || forwarded.Port() == strconv.Itoa(port) ||
		forwarded.Path != "/dashboard" || forwarded.RawQuery != "code=forwarded" || forwarded.Fragment != "return" {
		t.Fatalf("client received %q, want forwarded loopback URL with %s", e.Args.URL, suffix)
	}
	localAddr = forwarded.Host
	httpClient := &http.Client{Timeout: 5 * time.Second}
	resp, err := httpClient.Get(e.Args.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || string(body) != "upstream service: /dashboard?code=forwarded" {
		t.Fatalf("local forward returned %q, %v", body, err)
	}
	if err := json.Unmarshal(events[1], &e); err != nil || e.Args.URL != "file:///etc/hosts" {
		t.Fatalf("client received %s, %v", events[1], err)
	}
}
