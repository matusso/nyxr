package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/matusso/nyxr/internal/config"
)

// checkKind is one family of active checks under "nyxr check". Each kind owns
// its flags and its registry of target types, so a new protocol or test is a
// registry entry, not a new top-level command. Completions are generated from
// this table.
type checkKind struct {
	description string
	run         func(args []string, out io.Writer) error
	types       func() []completionItem
}

var checkKinds = map[string]checkKind{
	"creds":        {"try a device's default or given credentials", runCredsCheck, credTypes},
	"logo-recover": {"recover Siemens LOGO! 8 access-control accounts over TCP/10005 (CVE-2019-10920)", runLOGORecover, func() []completionItem { return nil }},
}

// credTarget is one device family "nyxr check creds" can test, over whatever
// protocol it speaks. try runs a single login attempt; stop reports that
// further guesses are pointless (success, or a device that refuses every
// password).
type credTarget struct {
	description string
	port        uint16
	username    string
	passwords   []string
	try         func(ctx context.Context, addr netip.AddrPort, user, pw string, timeout time.Duration) (code int, result string, stop bool, err error)
}

var credTargets = map[string]credTarget{
	"siemens-logo": {"Siemens LOGO! 8 web login (LOGO!Soft UAM over HTTP)", 80, "Web User", defaultLOGOPasswords, tryLOGO},
}

func credTypes() []completionItem {
	var items []completionItem
	for _, name := range slices.Sorted(maps.Keys(credTargets)) {
		items = append(items, completionItem{name, credTargets[name].description})
	}
	return items
}

type credResult struct {
	Password string `json:"password"`
	Code     int    `json:"code"`
	Result   string `json:"result"`
}

// runCheck drives active checks. Unlike scan and listen, which only read,
// these submit data (such as credentials) to the device, so every kind must
// gate itself behind an explicit --allow-targets scope.
func runCheck(args []string, out io.Writer) error {
	kinds := strings.Join(slices.Sorted(maps.Keys(checkKinds)), ", ")
	if len(args) == 0 {
		return fmt.Errorf("check requires a kind (%s): nyxr check KIND --target-type TYPE --allow-targets CIDR [flags] IP", kinds)
	}
	k, ok := checkKinds[args[0]]
	if !ok {
		return fmt.Errorf("unknown check %q (available: %s)", args[0], kinds)
	}
	return k.run(args[1:], out)
}

func runCredsCheck(args []string, out io.Writer) error {
	types := strings.Join(slices.Sorted(maps.Keys(credTargets)), ", ")
	fs := flag.NewFlagSet("check creds", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	targetType := fs.String("target-type", "", "device family to test: "+types)
	allow := fs.String("allow-targets", "", "authorized IP/CIDR scope (required)")
	port := fs.Uint("port", 0, "service port (default: the target type's)")
	username := fs.String("username", "", "account name (default: the target type's)")
	var passwords multiFlag
	fs.Var(&passwords, "password", "password to try (repeatable); defaults to the target type's known defaults")
	jsonOut := fs.Bool("json", false, "machine-readable results")
	timeout := fs.Duration("timeout", 8*time.Second, "per-attempt timeout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	tt, ok := credTargets[*targetType]
	if !ok {
		return fmt.Errorf("--target-type must be one of: %s", types)
	}
	if *allow == "" || fs.NArg() != 1 {
		return errors.New("check creds requires --allow-targets and exactly one TARGET")
	}
	if *port > 65535 {
		return errors.New("invalid --port")
	}
	if *port == 0 {
		*port = uint(tt.port)
	}
	if *username == "" {
		*username = tt.username
	}
	target, err := netip.ParseAddr(fs.Arg(0))
	if err != nil {
		return fmt.Errorf("TARGET must be an IP address: %w", err)
	}
	scope, err := config.ParseAllowTargets([]string{*allow})
	if err != nil {
		return err
	}
	if !inScope(target, scope) {
		return fmt.Errorf("TARGET %s is outside --allow-targets", target)
	}
	if len(passwords) == 0 {
		passwords = tt.passwords
	}
	if len(passwords) > 64 {
		return errors.New("refusing more than 64 passwords: this is a default-credential check, not a brute-force tool")
	}

	addr := netip.AddrPortFrom(target, uint16(*port))
	var results []credResult
	for _, pw := range passwords {
		code, meaning, stop, err := tt.try(context.Background(), addr, *username, pw, *timeout)
		r := credResult{Password: pw, Code: code, Result: meaning}
		if err != nil {
			r.Result = "error: " + err.Error()
		}
		results = append(results, r)
		if stop {
			break
		}
		time.Sleep(250 * time.Millisecond) // gentle on the device
	}

	if *jsonOut {
		enc := json.NewEncoder(out)
		enc.SetEscapeHTML(false)
		return enc.Encode(results)
	}
	for _, r := range results {
		fmt.Fprintf(out, "password %-12q -> %d %s\n", r.Password, r.Code, r.Result)
	}
	return nil
}

func inScope(a netip.Addr, scope []netip.Prefix) bool {
	for _, p := range scope {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// multiFlag collects a repeated string flag; it also carries the defaults.
type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}
