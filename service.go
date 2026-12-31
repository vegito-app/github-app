package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"time"
)

const proxyOrigin = "http://localhost"

var denied = errors.New("Vault access denied, check proxy bootstrap and policy")

func socketClient(path string) *http.Client {
	return &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", path)
		}}}
}

type session struct {
	renewAt, issueAt, retryAt time.Time
	failures                  int
}

func (v *session) step(s issuer, now time.Time) error {
	now = now.Round(0)
	if now.Before(v.retryAt) {
		return nil
	}
	err := v.refresh(s, now)
	if err == nil {
		v.failures = 0
		return nil
	}
	v.failures++
	v.retryAt = now.Add(15 * time.Second)
	if v.failures >= 3 {
		v.retryAt = now.Add(2 * time.Minute)
		v.failures = 0
	}
	if errors.Is(err, denied) {
		return denied
	}
	return errors.New("issuer refresh failed")
}

func (v *session) refresh(s issuer, now time.Time) error {
	if !now.Before(v.renewAt) {
		// Proxy owns the credential. Only decode the renewed lifetime.
		var out struct {
			Auth struct {
				TTL int `json:"lease_duration"`
			}
		}
		if e := s.request(proxyOrigin+"/v1/auth/token/renew-self", "X-Vault-Token", "", struct{}{}, &out); e != nil {
			return e
		}
		if out.Auth.TTL <= 0 || out.Auth.TTL > 3600 {
			return denied
		}
		v.renewAt = now.Add(10 * time.Minute)
		if out.Auth.TTL < 3599 {
			fmt.Fprintln(os.Stderr, "Vault lifetime limited, arrange fresh bootstrap")
		}
	}
	if !now.Before(v.issueAt) {
		l, e := s.exchange(now, "")
		if e != nil {
			return e
		}
		if e = publish(s.dir, l); e != nil {
			return e
		}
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
