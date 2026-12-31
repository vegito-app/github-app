package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var denied = errors.New("Vault credential rejected, replace token")
var changed = errors.New("Vault credential changed")

type session struct {
	hash                               [32]byte
	renewAt, expires, issueAt, retryAt time.Time
	blocked                            bool
	failures                           int
}

func (s issuer) token() (string, error) {
	b, e := privateFile(filepath.Join(s.credentials, "vault_token"))
	token := strings.TrimSpace(string(b))
	if e != nil || token == "" || strings.ContainsAny(token, " \t\r\n\x00") {
		return "", errors.New("private Vault token unavailable")
	}
	return token, nil
}

// Reopen the file before every call. A new generation must pass lookup first.
func (v *session) current(s issuer) (string, error) {
	t, e := s.token()
	if e != nil || sha256.Sum256([]byte(t)) != v.hash {
		return "", changed
	}
	return t, nil
}

func (v *session) step(s issuer, now time.Time) error {
	now = now.Round(0) // Wall time includes host suspend.
	t, e := s.token()
	if e != nil {
		return e
	}
	hash := sha256.Sum256([]byte(t))
	if hash != v.hash {
		*v = session{hash: hash}
	}
	if v.blocked {
		return nil
	}
	if !v.expires.IsZero() && !now.Before(v.expires) {
		v.blocked = true
		return denied
	}
	if now.Before(v.retryAt) {
		return nil
	}
	e = v.refresh(s, now)
	if errors.Is(e, denied) {
		v.blocked = true
		return e
	}
	if e != nil {
		v.failures++
		if v.failures >= 3 {
			v.retryAt = now.Add(2 * time.Minute)
			v.failures = 0
		} else {
			v.retryAt = now.Add(15 * time.Second)
		}
		return errors.New("issuer refresh failed")
	}
	v.failures = 0
	return nil
}

func (v *session) refresh(s issuer, now time.Time) error {
	if v.expires.IsZero() {
		t, e := v.current(s)
		if e != nil {
			return e
		}
		var out struct {
			Data struct {
				Policies  []string
				Renewable bool
				Uses      int `json:"num_uses"`
				Period    int
				Cap       int `json:"explicit_max_ttl"`
				TTL       int
			}
		}
		if e = s.request(s.vault+"/v1/auth/token/lookup-self", "X-Vault-Token", t, nil, &out); e != nil {
			return e
		}
		d := out.Data
		if len(d.Policies) != 1 || d.Policies[0] != "github-service-"+s.role || !d.Renewable || d.Uses != 0 || d.Period != 3600 || d.Cap < 7200 || d.Cap > 604800 || d.TTL <= 0 {
			return denied
		}
		v.expires = now.Add(time.Duration(d.TTL) * time.Second)
	}
	if !now.Before(v.renewAt) {
		t, e := v.current(s)
		if e != nil {
			return e
		}
		var out struct {
			Auth struct {
				Token string `json:"client_token"`
				TTL   int    `json:"lease_duration"`
			}
		}
		if e = s.request(s.vault+"/v1/auth/token/renew-self", "X-Vault-Token", t, map[string]string{}, &out); e != nil {
			return e
		}
		if out.Auth.Token != t || out.Auth.TTL <= 0 || out.Auth.TTL > 3600 {
			return denied
		}
		v.expires = now.Add(time.Duration(out.Auth.TTL) * time.Second)
		v.renewAt = now.Add(10 * time.Minute)
		if out.Auth.TTL < 3600 {
			fmt.Fprintln(os.Stderr, "Vault lifetime limited, arrange replacement now")
		}
	}
	if !now.Before(v.issueAt) {
		t, e := v.current(s)
		if e != nil {
			return e
		}
		l, e := s.exchange(now, t)
		if e != nil {
			return e
		}
		if _, e = v.current(s); e != nil {
			return e
		}
		if e = publish(s.dir, l); e != nil {
			return e
		}
		// Leave a 40 minute reserve across the nightly suspension.
		v.issueAt = l.Expires.Add(-40 * time.Minute)
		if v.issueAt.Before(now.Add(time.Minute)) {
			v.issueAt = now.Add(time.Minute)
		}
	}
	return nil
}

func (s issuer) runService() error {
	var v session
	for {
		now := time.Now().UTC()
		s.removeExpired(now)
		if e := v.step(s, now); e != nil {
			fmt.Fprintln(os.Stderr, e)
		}
		time.Sleep(5 * time.Second)
	}
}
