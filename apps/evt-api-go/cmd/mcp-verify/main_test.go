package main

import (
	"github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/mcpverify"
	"io"
	"strings"
	"testing"
)

func TestBoundedInput(t *testing.T) {
	for _, tc := range []struct {
		raw string
		ok  bool
	}{{strings.Repeat("x", mcpverify.MaxMessage+1), false}, {strings.Repeat("x", mcpverify.MaxMessage) + "\n" + strings.Repeat("x", mcpverify.MaxMessage), true}} {
		r := &boundedInput{ReadCloser: io.NopCloser(strings.NewReader(tc.raw))}
		_, e := io.Copy(io.Discard, r)
		if (e == nil) != tc.ok {
			t.Fatal("stdio limit did not match")
		}
	}
}
