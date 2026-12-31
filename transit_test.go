package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTransit(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{collector, developer} {
		t.Run(role, func(t *testing.T) {
			now := time.Unix(1900000000, 0).UTC()
			s := issuer{role: role, credentials: t.TempDir(), dir: t.TempDir(), repos: []string{project}, transit: &identity{AppID: "123", InstallationID: "456"}}
			for _, name := range []string{"role_id", "secret_id"} {
				if err := os.WriteFile(filepath.Join(s.credentials, name), []byte("synthetic"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "POST" {
					t.Error("unexpected method")
				}
				switch r.URL.Path {
				case "/v1/auth/approle/login":
					io.WriteString(w, `{"auth":{"client_token":"single-use"}}`)
				case "/v1/transit/sign/github-" + role + "/sha2-256":
					var body map[string]string
					if r.Header.Get("X-Vault-Token") != "single-use" || json.NewDecoder(r.Body).Decode(&body) != nil || len(body) != 2 || body["signature_algorithm"] != "pkcs1v15" {
						t.Error("wrong signing request")
					}
					input, e := base64.StdEncoding.DecodeString(body["input"])
					if e != nil || string(input) != jwtInput("123", now, 120) {
						t.Error("wrong input")
					}
					hash := sha256.Sum256(input)
					sig, e := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, hash[:])
					if e != nil {
						t.Error("sign failed")
					}
					fmt.Fprintf(w, `{"data":{"signature":"vault:v2:%s"}}`, base64.StdEncoding.EncodeToString(sig))
				case "/app/installations/456/access_tokens":
					parts := strings.Split(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), ".")
					if len(parts) != 3 || r.Header.Get("X-Vault-Token") != "" {
						t.Error("bad boundaries")
						return
					}
					hash := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
					sig, e := base64.RawURLEncoding.DecodeString(parts[2])
					if e != nil || rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, hash[:], sig) != nil {
						t.Error("invalid RS256")
					}
					data, _ := base64.RawURLEncoding.DecodeString(parts[1])
					var claims struct {
						Iat, Exp int64
						Iss      string
					}
					if json.Unmarshal(data, &claims) != nil || claims.Iat != now.Unix()-60 || claims.Exp != now.Unix()+120 || claims.Iss != "123" {
						t.Error("bad claims")
					}
					p, _ := s.permissions()
					json.NewEncoder(w).Encode(map[string]any{"permissions": p, "token": "synthetic", "expires_at": now.Add(time.Hour)})
				default:
					t.Error("unexpected path")
					w.WriteHeader(403)
				}
			}))
			defer api.Close()
			s.client = api.Client()
			s.github = api.URL
			s.vault = api.URL
			steps := 0
			// Stop the retry loop after checking the failed renewal and expiry cleanup.
			defer func() {
				if recover() != "stop" || steps != 3 {
					t.Fatal("renewal sequence")
				}
			}()
			s.renew(func() time.Time { return now }, func(delay time.Duration) {
				steps++
				path := filepath.Join(s.dir, "installation.json")
				_, e := os.Stat(path)
				switch steps {
				case 1:
					if delay != 55*time.Minute || e != nil {
						t.Fatal("missing lease")
					}
					now = now.Add(delay)
				case 2:
					if delay != time.Minute || e != nil {
						t.Fatal("reused SecretID")
					}
					now = now.Add(5 * time.Minute)
				case 3:
					if !os.IsNotExist(e) {
						t.Fatal("expired lease retained")
					}
					panic("stop")
				}
			})
		})
	}
}

func TestMalformedTransit(t *testing.T) {
	for _, bad := range []string{"vault:v0:bad", "vault:v1:AA==", "vault:v1:%%%", "unknown"} {
		s := issuer{transit: &identity{}, vault: "https://mock.invalid", client: &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"data":{"signature":"` + bad + `"}}`))}, nil
		})}}
		if _, e := s.transitSign("dummy", time.Now()); e == nil {
			t.Fatal("bad signature accepted")
		}
	}
}
