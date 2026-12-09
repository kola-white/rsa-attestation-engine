package httpapi

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	evtdb "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/db"
)

func TestPortableLifecycleLostCommitResponse(t *testing.T) {
	x, engine, original := lifecycleSetup(t, true)
	op := lifecycleGrant(t, x, original.CredentialID, "RENEW")
	signer := &lifecycleSigner{Signer: engine.Signer}
	engine.Signer = signer
	cfg := x.f.pool.Config().Copy()
	if net.ParseIP(cfg.ConnConfig.Host) == nil || !net.ParseIP(cfg.ConnConfig.Host).IsLoopback() || cfg.ConnConfig.TLSConfig != nil {
		t.Skip("fault injection requires isolated loopback PostgreSQL without TLS")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	upstream := net.JoinHostPort(cfg.ConnConfig.Host, strconv.Itoa(int(cfg.ConnConfig.Port)))
	dropped := make(chan struct{})
	done := make(chan struct{})
	var closeOnce sync.Once
	go func() {
		defer close(done)
		client, err := listener.Accept()
		if err != nil {
			return
		}
		defer client.Close()
		server, err := net.DialTimeout("tcp", upstream, 5*time.Second)
		if err != nil {
			return
		}
		defer server.Close()
		go func() { io.Copy(server, client); server.Close() }()
		for {
			header := make([]byte, 5)
			if _, err = io.ReadFull(server, header); err != nil {
				return
			}
			size := int(binary.BigEndian.Uint32(header[1:])) - 4
			if size < 0 || size > 16<<20 {
				return
			}
			body := make([]byte, size)
			if _, err = io.ReadFull(server, body); err != nil {
				return
			}
			// PostgreSQL emits this only after the transaction commits. Drop it
			// before the client receives an acknowledgement, then lose the socket.
			if header[0] == 'C' && string(body) == "COMMIT\x00" {
				closeOnce.Do(func() { close(dropped) })
				return
			}
			if _, err = client.Write(append(header, body...)); err != nil {
				return
			}
		}
	}()
	cfg.ConnConfig.Host = "127.0.0.1"
	cfg.ConnConfig.Port = uint16(listener.Addr().(*net.TCPAddr).Port)
	cfg.MaxConns = 1
	cfg.MinConns = 0
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	proxied := *engine
	proxied.DB = &evtdb.DB{Pool: pool}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	result, err := proxied.ApplyLifecycle(ctx, op)
	if !errors.Is(err, evtdb.ErrLifecycleReconcile) || result.Credential != "" {
		t.Fatal("ambiguous COMMIT exposed artifact or omitted reconciliation requirement", err)
	}
	select {
	case <-dropped:
	case <-ctx.Done():
		t.Fatal("server commit acknowledgement was not actually dropped")
	}
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("fault proxy did not stop")
	}
	// A separate connection resolves what really committed; replay must neither
	// sign again nor allocate another credential/status index.
	committed, found, err := engine.ReconcileLifecycle(context.Background(), op)
	if err != nil || !found || committed.Credential == "" {
		t.Fatal("committed operation was lost", err)
	}
	if replay := lifecycleApply(t, engine, op); replay != committed || signer.calls.Load() != 1 {
		t.Fatal("ambiguous outcome retried signing or changed committed bytes")
	}
	lifecycleCounts(t, x, 1)
}
