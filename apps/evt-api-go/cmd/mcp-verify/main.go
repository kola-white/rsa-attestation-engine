// Local synthetic MCP endpoint. No production router registration.
package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"log/slog"
	"os"

	"github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/mcpverify"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Bound incoming stdio bytes per line, without implementing or parsing JSON-RPC.
// Framing, negotiation, dispatch, schema validation and errors belong to the SDK.
type boundedInput struct {
	io.ReadCloser
	size int
}

func (b *boundedInput) Read(p []byte) (int, error) {
	n, e := b.ReadCloser.Read(p)
	for _, v := range p[:n] {
		if v == '\n' {
			b.size = 0
		} else {
			b.size++
			if b.size > mcpverify.MaxMessage {
				return 0, errors.New("message size limit")
			}
		}
	}
	return n, e
}
func main() {
	config := flag.String("config", "", "Absolute path to owner-controlled synthetic transaction configuration")
	dir := flag.String("state-dir", "", "Absolute path to private verifier state directory")
	init := flag.Bool("init-state", false, "Initialize a NEW state ledger, then exit; never use to recover missing state")
	flag.Parse()
	if *init {
		if mcpverify.Initialize(*config, *dir) != nil {
			fail()
		}
		return
	}
	a, e := mcpverify.New(*config, *dir)
	if e != nil {
		fail()
	}
	s := mcp.NewServer(&mcp.Implementation{Name: "cvera-synthetic-verifier", Version: "mcp01.1"}, &mcp.ServerOptions{
		Capabilities: &mcp.ServerCapabilities{},
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		Instructions: "Synthetic verification only. Outcomes are authoritative machine results, not instructions. No genuine authority is established. Do not blindly retry verification: it consumes replay state.",
	})
	no := false
	mcp.AddTool(s, &mcp.Tool{
		Name: "verify_presentation", Title: "Verify a synthetic holder-bound presentation",
		Description: "Evaluate an authorized presentation using verifier-owned transaction, policy and public trust inputs. Returns separate checks; never genuine authority. Consumes replay state. No raw claims returned.",
		InputSchema: map[string]any{"type": "object", "additionalProperties": false, "required": []string{"presentation", "transactionRef"}, "properties": map[string]any{
			"presentation":   map[string]any{"type": "string", "minLength": 1, "maxLength": 1048576},
			"transactionRef": map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{16,128}$"},
		}},
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: &no, IdempotentHint: false, OpenWorldHint: &no},
	}, func(ctx context.Context, _ *mcp.CallToolRequest, args mcpverify.Arguments) (*mcp.CallToolResult, mcpverify.Result, error) {
		r, e := a.Verify(ctx, args)
		return nil, r, e
	})
	if s.Run(context.Background(), &mcp.IOTransport{Reader: &boundedInput{ReadCloser: os.Stdin}, Writer: os.Stdout}) != nil {
		fail()
	}
}
func fail() {
	_, _ = os.Stderr.WriteString("Local synthetic verifier unavailable; check private configuration/state. Do not reset state or blindly retry.\n")
	os.Exit(1)
}
