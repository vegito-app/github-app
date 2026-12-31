package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestServiceLifecycle(t *testing.T) {
	now := time.Unix(1900000000, 0).UTC()
	s := issuer{service: true, role: collector, repos: []string{"test"}, transit: &identity{AppID: "1", InstallationID: "2"}, credentials: t.TempDir(), dir: t.TempDir(), github: "https://github.invalid", vault: proxyOrigin}
	renew, issued, calls := 0, 0, 0
	status := 200
	s.client = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		var body any
		if _, present := r.Header["X-Vault-Token"]; present {
			t.Fatal("stale credential")
		}
		if status == 200 {
			switch r.URL.Path {
			case "/v1/auth/token/renew-self":
				renew++
				body = map[string]any{"auth": map[string]any{"lease_duration": 3600}}
			case "/v1/transit/sign/github-metrics-collector/sha2-256":
				body = map[string]any{"data": map[string]string{"signature": "vault:v1:" + base64.StdEncoding.EncodeToString(make([]byte, 256))}}
			case "/app/installations/2/access_tokens":
				issued++
				p, _ := s.permissions()
				body = map[string]any{"permissions": p, "token": fmt.Sprint(issued), "expires_at": now.Add(time.Hour)}
			default:
				t.Fatal("unexpected operation")
			}
		}
		b, _ := json.Marshal(body)
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(string(b)))}, nil
	})}
	s.proxy = s.client
	var v session
	step := func(d time.Duration, want error) {
		now = now.Add(d)
		if got := v.step(s, now); got != want {
			t.Fatalf("step error: %v", got)
		}
	}
	step(0, nil)
	step(9*time.Minute, nil)
	if renew != 1 || issued != 1 {
		t.Fatal("early renewal")
	}
	step(time.Minute, nil)
	if renew != 2 || issued != 1 {
		t.Fatal("renewal should not reissue")
	}
	step(35*time.Minute, nil)
	if renew != 3 || issued != 2 {
		t.Fatal("missed wake")
	}
	status = 403
	step(10*time.Minute, denied)
	before := calls
	step(5*time.Second, nil)
	if calls != before {
		t.Fatal("retried too soon")
	}
	status = 200
	step(10*time.Second, nil)
	step(10*time.Minute, nil)
	if renew != 5 || issued != 3 {
		t.Fatal("recovery failed")
	}
	b, _ := os.ReadFile(filepath.Join(s.dir, "installation.json"))
	var l lease
	if json.Unmarshal(b, &l) != nil || l.Token != "3" {
		t.Fatal("old installation token")
	}
	now = now.Add(61 * time.Minute)
	status = 503
	before = calls
	for i := 0; i < 20; i++ {
		now = now.Add(5 * time.Second)
		_ = v.step(s, now)
	}
	if calls-before != 3 {
		t.Fatal("unbounded retry")
	}
}

func TestSocketTransport(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	srv := http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/v1/auth/token/renew-self" || len(r.Header.Values("X-Vault-Token")) != 0 || r.Header.Get("Authorization") != "" {
			t.Error("wrong proxy request")
		}
		io.WriteString(w, `{"auth":{"lease_duration":3600}}`)
	})}
	defer srv.Close()
	go srv.Serve(ln)
	now := time.Now()
	v := session{issueAt: now.Add(time.Hour)}
	s := issuer{service: true, proxy: socketClient(path)}
	if v.step(s, now) != nil || !v.renewAt.Equal(now.Add(10*time.Minute)) {
		t.Fatal("renew failed")
	}
}
