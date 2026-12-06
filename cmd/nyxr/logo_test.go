package main

import (
	"bytes"
	"context"
	"hash/crc32"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

const fakeLOGOKey2 uint32 = 3096841386

func expectedToken(password string) uint32 {
	s := password + "+" + strconv.FormatUint(uint64(fakeLOGOKey2), 10)
	if len(s) > 32 {
		s = s[:32]
	}
	return crc32.ChecksumIEEE([]byte(s)) ^ fakeLOGOKey2
}

// fakeLOGO simulates the LOGO! UAM plaintext flow: it issues a challenge and
// accepts only the password whose token matches, exactly as login.js computes.
func fakeLOGO(t *testing.T, password string, webDisabled bool) *httptest.Server {
	t.Helper()
	const ref = "4294967291"
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		fn, param, _ := strings.Cut(string(body), ":")
		switch fn {
		case "UAMCHAL":
			_, _ = w.Write([]byte("700," + ref + "," + strconv.FormatUint(uint64(fakeLOGOKey2), 10)))
		case "UAMLOGIN":
			if webDisabled {
				_, _ = w.Write([]byte("707"))
				return
			}
			fields := strings.Split(param, ",")
			if len(fields) != 3 {
				_, _ = w.Write([]byte("603"))
				return
			}
			if fields[1] == strconv.FormatUint(uint64(expectedToken(password)), 10) {
				_, _ = w.Write([]byte("700," + ref))
			} else {
				_, _ = w.Write([]byte("702"))
			}
		case "UAMLOGOUT":
			_, _ = w.Write([]byte("700"))
		}
	}))
}

func serverBase(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return "http://" + u.Host
}

func TestLogoLoginCodes(t *testing.T) {
	ctx := context.Background()
	client := &http.Client{}

	srv := fakeLOGO(t, "s3cret", false)
	defer srv.Close()
	base := serverBase(t, srv)

	if code, _, err := logoLogin(ctx, client, base, "Web User", "s3cret"); err != nil || code != logoOK {
		t.Fatalf("correct password: code=%d err=%v", code, err)
	}
	if code, _, err := logoLogin(ctx, client, base, "Web User", "wrong"); err != nil || code != logoBadPassword {
		t.Fatalf("wrong password: code=%d err=%v", code, err)
	}

	disabled := fakeLOGO(t, "x", true)
	defer disabled.Close()
	if code, _, err := logoLogin(ctx, client, serverBase(t, disabled), "Web User", ""); err != nil || code != logoWebDisabled {
		t.Fatalf("web-disabled: code=%d err=%v", code, err)
	}
}

// An encrypted channel answers UAMCHAL with something other than 700,ref,key2;
// the check must report that rather than proceed on a bad challenge.
func TestLogoLoginRejectsEncryptedChannel(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("U2FsdGVkX1+garbage/base64"))
	}))
	defer srv.Close()
	if _, _, err := logoLogin(context.Background(), &http.Client{}, serverBase(t, srv), "Web User", ""); err == nil {
		t.Fatal("encrypted-channel challenge must be rejected with an error")
	}
}

func TestLogoScopeAndArgs(t *testing.T) {
	var out bytes.Buffer
	if err := runCheck([]string{"creds", "--target-type", "siemens-logo", "--allow-targets", "10.0.0.0/8", "192.168.0.1"}, &out); err == nil ||
		!strings.Contains(err.Error(), "outside --allow-targets") {
		t.Fatalf("out-of-scope target must be refused: %v", err)
	}
	out.Reset()
	if err := runCheck([]string{"creds", "--target-type", "siemens-logo", "203.0.113.5"}, &out); err == nil {
		t.Fatal("missing --allow-targets must be refused")
	}
	if err := runCheck([]string{"status"}, &out); err == nil {
		t.Fatal("unknown check kind must be refused")
	}
	if err := runCheck([]string{"creds", "--target-type", "nope", "--allow-targets", "10.0.0.0/8", "10.0.0.1"}, &out); err == nil ||
		!strings.Contains(err.Error(), "siemens-logo") {
		t.Fatalf("unknown target type must be refused with the list: %v", err)
	}
}
