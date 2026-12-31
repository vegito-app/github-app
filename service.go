package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

func (s issuer) googleIdentity() (string, error) {
	audience := "https://vault.vegito.app/github-cloud-run/" + s.role
	req, err := http.NewRequestWithContext(s.ctx, "GET", s.metadata+"?audience="+url.QueryEscape(audience), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Metadata-Flavor", "Google")
	res, err := s.client.Do(req)
	if err != nil {
		return "", errors.New("identity unavailable")
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, 16385))
	if err != nil || res.StatusCode != 200 || len(b) == 0 || len(b) > 16384 {
		return "", errors.New("identity unavailable")
	}
	return string(b), nil
}

// Cloud Run IAM authenticates the caller before forwarding the request.
func (s issuer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != "POST" || r.URL.Path != "/token" || r.URL.RawQuery != "" || r.ContentLength != 0 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	s.ctx = ctx
	l, err := s.issue(s.clock())
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(l)
}

func serve(args []string) error {
	invalid := errors.New("serve requires a fixed role and repository list")
	if len(args) < 2 || len(args) > 501 {
		return invalid
	}
	s := issuer{clock: time.Now, role: args[0], repos: args[1:], vault: "https://vault.vegito.app", github: "https://api.github.com",
		metadata: "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity",
		client:   &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	if _, err := s.permissions(); err != nil {
		return invalid
	}
	port := os.Getenv("PORT")
	if port == "" || strings.Contains(port, ":") {
		return errors.New("PORT required")
	}
	srv := http.Server{Addr: ":" + port, Handler: s, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 25 * time.Second, IdleTimeout: 30 * time.Second, ErrorLog: log.New(io.Discard, "", 0)}
	return srv.ListenAndServe()
}
