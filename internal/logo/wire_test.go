package logo

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestBuildRequestMatchesKnownFrame(t *testing.T) {
	// The exact GetProfile frame LOGO!Soft and SySS's slig.nse send.
	want, _ := hex.DecodeString("4bc001e0000000000000000047657450726f66696c65000010270000")
	if got := BuildRequest("GetProfile", nil); !bytes.Equal(got, want) {
		t.Fatalf("GetProfile frame = %x, want %x", got, want)
	}
}
