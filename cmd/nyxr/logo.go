package main

import (
	"context"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// tryLOGO adapts one LOGO!Soft UAM login to "nyxr check creds": success
// needs no further guesses, and a disabled web server refuses every password.
func tryLOGO(ctx context.Context, addr netip.AddrPort, user, pw string, timeout time.Duration) (int, string, bool, error) {
	code, meaning, err := logoLogin(ctx, &http.Client{Timeout: timeout}, "http://"+addr.String(), user, pw)
	return code, meaning, code == logoOK || code == logoWebDisabled, err
}

// defaultLOGOPasswords are the credentials left in place most often: an empty
// password and the string LOGO! ships in its own tutorials. There is no single
// factory default; the password is set in LOGO!Soft Comfort.
var defaultLOGOPasswords = []string{"", "LOGO"}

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
