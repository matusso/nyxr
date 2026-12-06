package service

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// logoLoginPage carries the LOGO! 8 web application's own markers.
const logoLoginPage = `<html><head><title>LOGO!</title>
<script>var logo_public_key1="6E0D...";var logo_current_password="";</script>
</head><body><form id="logo_login" name="staySignedIn"></form></body></html>`

func TestAdaptiveLOGOValidation(t *testing.T) {
	var login atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "CNIX HTTP Server 1.0")
		if r.URL.Path == "/logo_login.shtm" {
			login.Add(1)
			_, _ = io.WriteString(w, logoLoginPage)
			return
		}
		_, _ = io.WriteString(w, "<html><body>LOGO</body></html>")
	}))
	defer srv.Close()

	o := testEngine(t, ProbeHTTP).Interrogate(context.Background(), targetOf(t, srv.Listener.Addr().String()))
	if o.Service != "http" || o.Product != "Siemens LOGO! 8" || login.Load() != 1 {
		t.Fatalf("LOGO! product path failed: logins=%d result=%+v", login.Load(), o)
	}
	for _, k := range []string{"logo.mgmt_port", "logo.advisory", "logo.confidence"} {
		if o.Attributes[k] == "" {
			t.Errorf("missing attribute %s: %+v", k, o.Attributes)
		}
	}
	last := o.ProbeUpdates[len(o.ProbeUpdates)-1]
	if last.Probe != "logo-validation" || last.Outcome != "matched" {
		t.Fatalf("missing LOGO! confidence update: %+v", last)
	}
}

// A CNIX server without the LOGO! application markers must not be labelled a
// LOGO!, and a single marker is not enough to confirm one.
func TestLOGOMarkersGuardBothSides(t *testing.T) {
	if logoMarkers([]byte("<html>generic CNIX device, logo_login only</html>")) {
		t.Error("a single marker must not confirm LOGO!")
	}
	if !logoMarkers([]byte(logoLoginPage)) {
		t.Error("the LOGO! login page must be recognized")
	}

	var login atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "CNIX HTTP Server 1.0")
		if r.URL.Path == "/logo_login.shtm" {
			login.Add(1)
		}
		_, _ = io.WriteString(w, "<html><body>not a LOGO device</body></html>")
	}))
	defer srv.Close()
	o := testEngine(t, ProbeHTTP).Interrogate(context.Background(), targetOf(t, srv.Listener.Addr().String()))
	if o.Product == "Siemens LOGO! 8" {
		t.Fatalf("CNIX without markers must not be labelled LOGO!: %+v", o)
	}
	if login.Load() != 1 {
		t.Fatalf("validator should attempt exactly one read-only login GET, got %d", login.Load())
	}
}
