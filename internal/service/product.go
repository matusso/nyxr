package service

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/matusso/nyxr/internal/observe"
)

var envoyVersion = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(?:-[a-zA-Z0-9.+-]+)?$`)

// validateProduct adds a product hypothesis only after observed HTTP metadata
// makes its read-only validator useful. A failed validator keeps the proven
// protocol and header claim; it never promotes another product by elimination.
func (e *Engine) validateProduct(ctx context.Context, t Target, o *observe.Observation) {
	if ctx.Err() != nil || !e.enabled[ProbeHTTP] {
		return
	}
	// A LOGO! 8 base module serves its web application from an embedded CNIX
	// HTTP server. CNIX is not unique to Siemens, so the module is confirmed
	// from the LOGO! application's own markers, not the Server banner alone.
	if o.Service == "http" && strings.Contains(o.Attributes["http.server"], "CNIX HTTP Server") {
		e.validateLOGO(ctx, t, o)
		return
	}
	if !strings.EqualFold(o.Product, "envoy") || (o.Service != "http" && o.Service != "https") {
		return
	}
	name := "envoy-validation"
	p := &probePlanner{
		transport: "product", families: []string{name, "unknown"}, prob: []float64{0.6, 0.4},
		candidates: map[string]bool{name: true}, attempted: map[string]bool{},
	}
	probe, gain, score := p.next()
	if probe == "" || gain < 0.0001 || !e.probeBudget(o) {
		return
	}
	before := p.probabilities()
	o.ProbeDecisions = append(o.ProbeDecisions, observe.ProbeDecision{
		Probe: name, InformationGain: gain, Score: score, Hypotheses: before,
	})
	o.ProbesAttempted = append(o.ProbesAttempted, name)
	start := len(o.Evidence)
	var temp observe.Observation
	var ev observe.Evidence
	var data []byte
	var ok bool
	if o.TLS != nil {
		alpn := []string{"http/1.1"}
		if o.TLS.ALPN == "h2" {
			alpn = []string{"h2"}
		}
		tc, handshake, connected := e.handshake(ctx, t, alpn)
		o.Evidence = append(o.Evidence, handshake)
		if !connected {
			p.observeExchange(o, name, false, start, before, e)
			return
		}
		defer tc.Close()
		if tc.ConnectionState().NegotiatedProtocol == "h2" {
			ev, data, ok = e.probeHTTP2Exchange(ctx, t, tc, "/server_info", &temp)
		} else {
			ev, data, ok = e.probeHTTPExchange(ctx, t, tc, "tls", "/server_info", &temp)
		}
	} else {
		ev, data, ok = e.probeHTTPExchange(ctx, t, nil, "tcp", "/server_info", &temp)
	}
	ev.Probe, ev.Matched = name, ""
	version, validated := parseEnvoyInfo(data)
	ok = ok && validated
	if ok {
		ev.Matched = name
		o.Product, o.Version = "Envoy Proxy", version
		o.Attributes["envoy.validation"] = "server_info"
		o.Reason += "; Envoy server_info grammar validated"
	}
	o.Evidence = append(o.Evidence, ev)
	p.observeExchange(o, name, ok, start, before, e)
	if ok {
		o.Attributes["envoy.confidence"] = strconv.Itoa(p.confidence(name))
		o.Attributes["envoy.confidence_method"] = "heuristic"
		o.Attributes["envoy.confidence_model"] = "nyxr-planner/v1"
	}
}

// validateLOGO confirms a Siemens LOGO! 8 base module behind its CNIX web
// server with one read-only GET of the login page, then records the TCP/10005
// S7/LOGO!Soft management interface the SSA-542701 advisories concern. It
// reads only: it never submits credentials and never sends bytes to 10005.
func (e *Engine) validateLOGO(ctx context.Context, t Target, o *observe.Observation) {
	name := "logo-validation"
	p := &probePlanner{
		transport: "product", families: []string{name, "unknown"}, prob: []float64{0.6, 0.4},
		candidates: map[string]bool{name: true}, attempted: map[string]bool{},
	}
	probe, gain, score := p.next()
	if probe == "" || gain < 0.0001 || !e.probeBudget(o) {
		return
	}
	before := p.probabilities()
	o.ProbeDecisions = append(o.ProbeDecisions, observe.ProbeDecision{
		Probe: name, InformationGain: gain, Score: score, Hypotheses: before,
	})
	o.ProbesAttempted = append(o.ProbesAttempted, name)
	start := len(o.Evidence)
	var temp observe.Observation
	ev, data, ok := e.probeHTTPExchange(ctx, t, nil, "tcp", "/logo_login.shtm", &temp)
	ev.Probe, ev.Matched = name, ""
	ok = ok && logoMarkers(data)
	if ok {
		ev.Matched = name
		o.Product, o.Version = "Siemens LOGO! 8", ""
		o.Attributes["logo.web"] = "CNIX HTTP Server"
		o.Attributes["logo.mgmt_port"] = "10005/tcp"
		o.Attributes["logo.advisory"] = "SSA-542701: unauthenticated TCP/10005 access and hardcoded project cryptography before firmware V8.3 (CVE-2019-10919, CVE-2019-10920)"
		o.Reason += "; Siemens LOGO! 8 web application validated"
	}
	o.Evidence = append(o.Evidence, ev)
	p.observeExchange(o, name, ok, start, before, e)
	if ok {
		o.Attributes["logo.confidence"] = strconv.Itoa(p.confidence(name))
		o.Attributes["logo.confidence_method"] = "heuristic"
		o.Attributes["logo.confidence_model"] = "nyxr-planner/v1"
	}
}

// logoMarkers reports the LOGO! 8 web application's own identifiers rather than
// a generic CNIX banner: at least two distinct markers must appear.
func logoMarkers(data []byte) bool {
	hits := 0
	for _, m := range [][]byte{
		[]byte("logo_public_key"), []byte("logo_login"),
		[]byte("Logo_Hardware"), []byte("logo_current_password"),
	} {
		if bytes.Contains(data, m) {
			hits++
		}
	}
	return hits >= 2
}

// This grammar follows Envoy's documented GET /server_info response. Generic
// JSON containing a version or a Server header alone is not validation.
func parseEnvoyInfo(data []byte) (string, bool) {
	resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(data)), nil)
	if err != nil {
		return "", false
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxHTTPRead+1))
	if err != nil || len(body) > maxHTTPRead {
		return "", false
	}
	var info struct {
		Version string                     `json:"version"`
		State   string                     `json:"state"`
		Options map[string]json.RawMessage `json:"command_line_options"`
		Uptime  string                     `json:"uptime_current_epoch"`
	}
	if json.Unmarshal(body, &info) != nil || len(info.Options) == 0 || info.Uptime == "" {
		return "", false
	}
	switch info.State {
	case "LIVE", "DRAINING", "PRE_INITIALIZING", "INITIALIZING":
	default:
		return "", false
	}
	parts := strings.Split(info.Version, "/")
	if len(parts) < 4 || len(parts[0]) < 7 || len(parts[0]) > 64 || !envoyVersion.MatchString(parts[1]) ||
		(parts[2] != "Clean" && parts[2] != "Modified") || (parts[3] != "RELEASE" && parts[3] != "DEBUG") {
		return "", false
	}
	for _, c := range parts[0] {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return "", false
		}
	}
	return parts[1], true
}
