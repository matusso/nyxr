package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"hash/crc32"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/matusso/nyxr/internal/config"
)

// runLogo drives Siemens LOGO! 8 active checks. Unlike scan and listen, which
// only read, "logo login" submits credentials over the device's own web API,
// so it is gated behind an explicit --allow-targets scope. It speaks the
// LOGO!Soft UAM challenge/response (UAMCHAL then UAMLOGIN) in the clear; when
// a device negotiates an encrypted channel the plaintext challenge is refused
// and the check reports that rather than guessing crypto.
func runLogo(args []string, out io.Writer) error {
	if len(args) == 0 || args[0] != "login" {
		return errors.New(`logo requires the login subcommand: nyxr logo login --allow-targets CIDR [flags] TARGET`)
	}
	fs := flag.NewFlagSet("logo login", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	allow := fs.String("allow-targets", "", "authorized IP/CIDR scope (required)")
	port := fs.Uint("port", 80, "LOGO! web server port")
	username := fs.String("username", "Web User", "LOGO! web account name")
	var passwords multiFlag
	fs.Var(&passwords, "password", "password to try (repeatable); defaults to the known LOGO! defaults")
	jsonOut := fs.Bool("json", false, "machine-readable results")
	timeout := fs.Duration("timeout", 8*time.Second, "per-request timeout")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *allow == "" || fs.NArg() != 1 {
		return errors.New("logo login requires --allow-targets and exactly one TARGET")
	}
	if *port == 0 || *port > 65535 {
		return errors.New("invalid --port")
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
		passwords = defaultLOGOPasswords
	}
	if len(passwords) > 64 {
		return errors.New("refusing more than 64 passwords: this is a default-credential check, not a brute-force tool")
	}

	base := fmt.Sprintf("http://%s", net.JoinHostPort(target.String(), strconv.Itoa(int(*port))))
	client := &http.Client{Timeout: *timeout}
	ctx := context.Background()
	var results []logoResult
	for _, pw := range passwords {
		code, meaning, err := logoLogin(ctx, client, base, *username, pw)
		r := logoResult{Password: pw, Code: code, Result: meaning}
		if err != nil {
			r.Result = "error: " + err.Error()
		}
		results = append(results, r)
		if code == logoOK || code == logoWebDisabled {
			// A success needs no further guesses; a disabled web server
			// refuses every password, so stop rather than hammer it.
			break
		}
		time.Sleep(250 * time.Millisecond) // gentle on the controller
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

// defaultLOGOPasswords are the credentials left in place most often: an empty
// password and the string LOGO! ships in its own tutorials. There is no single
// factory default; the password is set in LOGO!Soft Comfort.
var defaultLOGOPasswords = multiFlag{"", "LOGO"}

type logoResult struct {
	Password string `json:"password"`
	Code     int    `json:"code"`
	Result   string `json:"result"`
}

// LOGO! UAM result codes, from the device's own pagecommon.js.
const (
	logoOK          = 700
	logoBadPassword = 702
	logoWebDisabled = 707
)

func logoMeaning(code int) string {
	switch code {
	case logoOK:
		return "success"
	case logoBadPassword:
		return "wrong password"
	case logoWebDisabled:
		return "web/remote access disabled on the device"
	default:
		return "login refused"
	}
}

// logoLogin runs one UAMCHAL/UAMLOGIN exchange and returns the device's result
// code. The password token mirrors LOGO!Soft's login.js: CRC32 of
// "password+key2" (first 32 bytes) XOR the server key, and a challenge token
// that folds the four session key words with the server key.
func logoLogin(ctx context.Context, client *http.Client, base, username, password string) (int, string, error) {
	kA1, kA2 := rand.Uint32(), rand.Uint32()
	kB1, kB2 := rand.Uint32(), rand.Uint32()
	chal := fmt.Sprintf("3,4,%d,%d,%d,%d", kA1, kA2, kB1, kB2)
	body, err := logoAJAX(ctx, client, base, "UAMCHAL", chal, "p")
	if err != nil {
		return 0, "", err
	}
	parts := strings.Split(strings.TrimSpace(string(body)), ",")
	if len(parts) != 3 || parts[0] != strconv.Itoa(logoOK) {
		return 0, "", fmt.Errorf("challenge refused (%q); the device may require an encrypted channel, which this check does not implement", strings.TrimSpace(string(body)))
	}
	ref, err1 := strconv.ParseUint(parts[1], 10, 32)
	key2, err2 := strconv.ParseUint(parts[2], 10, 32)
	if err1 != nil || err2 != nil {
		return 0, "", errors.New("malformed challenge reply")
	}

	token := logoPasswordToken(password, uint32(key2))
	challengeToken := kA1 ^ kA2 ^ kB1 ^ kB2 ^ uint32(key2)
	param := fmt.Sprintf("%s,%d,%d", username, token, challengeToken)
	body, err = logoAJAX(ctx, client, base, "UAMLOGIN", param, strconv.FormatUint(ref, 10))
	if err != nil {
		return 0, "", err
	}
	code, err := strconv.Atoi(strings.Split(strings.TrimSpace(string(body)), ",")[0])
	if err != nil {
		return 0, "", fmt.Errorf("unparseable login reply %q", strings.TrimSpace(string(body)))
	}
	if code == logoOK {
		// Release the session so the check leaves no login occupying the
		// device; best-effort, its result does not change the outcome.
		_, _ = logoAJAX(ctx, client, base, "UAMLOGOUT", strconv.FormatUint(ref, 10), strconv.FormatUint(ref, 10))
	}
	return code, logoMeaning(code), nil
}

// logoPasswordToken computes LOGO!Soft's password token: it uses CRC-32/IEEE,
// the same reflected polynomial as the device's MakeCRC32 table.
func logoPasswordToken(password string, key2 uint32) uint32 {
	s := password + "+" + strconv.FormatUint(uint64(key2), 10)
	if len(s) > 32 {
		s = s[:32]
	}
	return crc32.ChecksumIEEE([]byte(s)) ^ key2
}

func logoAJAX(ctx context.Context, client *http.Client, base, fn, param, hint string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/AJAX",
		strings.NewReader(fn+":"+param))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "text/plain")
	req.Header.Set("Security-Hint", hint)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d from /AJAX", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 4096))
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
