package logo

import (
	"bytes"
	"crypto/des"
	"encoding/hex"
	"testing"
)

// encryptForTest mirrors LogoMath.symEncrypt so the test can build a ciphertext
// the production Decrypt must reverse.
func encryptForTest(t *testing.T, block []byte) []byte {
	t.Helper()
	c, err := des.NewCipher(binKey)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]byte, len(block))
	for i := 0; i < len(block); i += 8 {
		c.Encrypt(out[i:i+8], block[i:i+8])
	}
	return out
}

func TestBuildRequestMatchesKnownFrame(t *testing.T) {
	// The exact GetProfile frame LOGO!Soft and SySS's slig.nse send.
	want, _ := hex.DecodeString("4bc001e0000000000000000047657450726f66696c65000010270000")
	if got := BuildRequest("GetProfile", nil); !bytes.Equal(got, want) {
		t.Fatalf("GetProfile frame = %x, want %x", got, want)
	}
}

func TestProfilesRoundTrip(t *testing.T) {
	plain := make([]byte, 128)
	for _, s := range profileSlots {
		plain[s.Off] = 1 // allowed
		copy(plain[s.Off+3:], s.Name)
		copy(plain[s.Off+19:], "LOGO")
	}
	plain[64] = 0 // web profile blocked, as on the lab unit
	var sum int
	for i := range 124 {
		sum += int(plain[i])
	}
	sum ^= 0xFFFF
	plain[124], plain[125] = byte(sum>>8), byte(sum)

	got, err := Decrypt(encryptForTest(t, plain))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("decrypt round-trip mismatch")
	}
	if !ValidProfile(got) {
		t.Fatal("checksum should validate")
	}
	accts := Profiles(got)
	if len(accts) != 4 || accts[0].Profile != "lsc" || accts[0].User != "lsc" ||
		string(accts[0].Password) != "LOGO" || !accts[0].Allowed {
		t.Fatalf("unexpected accounts: %+v", accts)
	}
	if accts[2].Profile != "web" || accts[2].Allowed {
		t.Fatalf("web profile should be blocked: %+v", accts[2])
	}
}
