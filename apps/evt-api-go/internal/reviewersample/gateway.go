package reviewersample

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	cp "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorprincipal"
	pa "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/presentationaccess"
)

type Workflow interface {
	Create(context.Context, string, string, string) (pa.Created, error)
	Status(context.Context, string, string) (pa.Created, error)
	Verify(context.Context, string, string, string) (pa.Outcome, error)
}
type job struct {
	ctx         context.Context
	tenant, ref string
}
type Gateway struct {
	genuine   Workflow
	sample    *Runtime
	account   string
	lookup    func(context.Context, string) (pa.Recipient, error)
	jobs      chan job
	mu        sync.Mutex
	pending   map[string]bool
	running   atomic.Bool
	uncertain atomic.Bool
}

func NewGateway(genuine Workflow, sample *Runtime, account string, lookup func(context.Context, string) (pa.Recipient, error)) (*Gateway, error) {
	if genuine == nil || account == "" || lookup == nil {
		return nil, ErrSample
	}
	return &Gateway{genuine: genuine, sample: sample, account: account, lookup: lookup, jobs: make(chan job, 4), pending: map[string]bool{}}, nil
}
func (g *Gateway) isSample(ctx context.Context, tenant string) (bool, error) {
	if !cp.Check(ctx, tenant) {
		return false, pa.ErrAccess
	}
	who, e := g.lookup(ctx, tenant)
	if e != nil || who.Account == "" {
		return false, pa.ErrAccess
	}
	return who.Account == g.account, nil
}
func (g *Gateway) usable(ctx context.Context) bool {
	return g != nil && g.sample != nil && g.running.Load() && !g.uncertain.Load() && g.sample.Ready(ctx)
}
func labeled(v pa.Created) pa.Created {
	v.Synthetic = true
	v.Participant = "AUTOMATED_SYNTHETIC_HOLDER"
	v.Notice = "Synthetic demonstration only. The sample participant responds automatically; no real person's credential or human approval is represented."
	v.HolderURL = ""
	return v
}
func (g *Gateway) enqueue(ctx context.Context, tenant, ref string) {
	key := tenant + "/" + ref
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.pending[key] || len(g.pending) >= 5 {
		return
	}
	select {
	case g.jobs <- job{ctx: context.WithoutCancel(ctx), tenant: tenant, ref: ref}:
		g.pending[key] = true
	default:
	}
}
func (g *Gateway) Create(ctx context.Context, tenant, id, purpose string) (pa.Created, error) {
	sample, e := g.isSample(ctx, tenant)
	if e != nil {
		return pa.Created{}, e
	}
	if !sample {
		return g.genuine.Create(ctx, tenant, id, purpose)
	}
	if !g.usable(ctx) {
		return pa.Created{}, pa.ErrFoundation
	}
	v, e := g.sample.service.Create(ctx, tenant, id, purpose)
	if e != nil {
		return pa.Created{}, e
	}
	if v.Status == "WAITING_FOR_HOLDER" || v.Status == "HOLDER_SELECTED" {
		g.enqueue(ctx, tenant, v.TransactionRef)
	}
	return labeled(v), nil
}
func (g *Gateway) Status(ctx context.Context, tenant, ref string) (pa.Created, error) {
	sample, e := g.isSample(ctx, tenant)
	if e != nil {
		return pa.Created{}, e
	}
	if !sample {
		return g.genuine.Status(ctx, tenant, ref)
	}
	if g.sample == nil {
		return pa.Created{}, pa.ErrUnavailable
	}
	v, e := g.sample.service.Status(ctx, tenant, ref)
	if e != nil {
		return pa.Created{}, e
	}
	if g.usable(ctx) && (v.Status == "WAITING_FOR_HOLDER" || v.Status == "HOLDER_SELECTED") {
		g.enqueue(ctx, tenant, ref)
	}
	return labeled(v), nil
}
func (g *Gateway) Verify(ctx context.Context, tenant, ref, presentation string) (pa.Outcome, error) {
	sample, e := g.isSample(ctx, tenant)
	if e != nil {
		return pa.Outcome{}, e
	}
	if !sample {
		return g.genuine.Verify(ctx, tenant, ref, presentation)
	}
	if !g.usable(ctx) {
		return pa.Outcome{}, pa.ErrFoundation
	}
	return g.sample.service.Verify(ctx, tenant, ref, presentation)
}

// Run is one bounded worker in the existing process. It automates only sample
// participation; the recipient must still call the actual verify tool.
func (g *Gateway) Run(ctx context.Context) {
	if !g.running.CompareAndSwap(false, true) {
		return
	}
	defer g.running.Store(false)
	for {
		select {
		case <-ctx.Done():
			return
		case j := <-g.jobs:
			task, cancel := context.WithTimeout(j.ctx, 5*time.Second)
			var e error
			if ctx.Err() != nil {
				cancel()
				return
			}
			if g.sample == nil || !cp.Check(task, j.tenant) {
				e = pa.ErrAccess
			} else {
				e = g.sample.prepare(task, j.tenant, j.ref)
			}
			cancel()
			if errors.Is(e, pa.ErrState) {
				g.uncertain.Store(true)
			} // Hold; never auto-repair or clear review-required state.
			g.mu.Lock()
			delete(g.pending, j.tenant+"/"+j.ref)
			g.mu.Unlock()
		}
	}
}
func (g *Gateway) Maintain(ctx context.Context) error {
	if g.sample == nil {
		return pa.ErrFoundation
	}
	return g.sample.Maintain(ctx)
}
func (g *Gateway) Health(ctx context.Context) map[string]any {
	out := map[string]any{"synthetic": true, "ready": g.usable(ctx), "reviewRequired": g.uncertain.Load()}
	if g.sample != nil {
		out["until"] = g.sample.config.Fixture.private.Until
	}
	return out
}

// PrivateGateway keeps all real-holder operations on their original genuine
// path. Only this account's ordinary authenticated receipt operations use its
// synthetic namespace; no transfer-capability dispatch or genuine fallback.
type PrivateGateway struct {
	*pa.Service
	gateway *Gateway
}

func (g *Gateway) Private(genuine *pa.Service) *PrivateGateway {
	return &PrivateGateway{Service: genuine, gateway: g}
}
func (p *PrivateGateway) PrivateReceipt(ctx context.Context, account, ref string) (pa.Receipt, error) {
	if account != p.gateway.account {
		return p.Service.PrivateReceipt(ctx, account, ref)
	}
	if p.gateway.sample == nil || !p.gateway.sample.config.AccountActive(ctx, account) {
		return pa.Receipt{}, pa.ErrUnavailable
	}
	return p.gateway.sample.service.PrivateReceipt(ctx, account, ref)
}
func (p *PrivateGateway) DeletePrivateReceipt(ctx context.Context, account, ref string) error {
	if account != p.gateway.account {
		return p.Service.DeletePrivateReceipt(ctx, account, ref)
	}
	if p.gateway.sample == nil || !p.gateway.sample.config.AccountActive(ctx, account) {
		return pa.ErrUnavailable
	}
	return p.gateway.sample.service.DeletePrivateReceipt(ctx, account, ref)
}

func (r *Runtime) stage(ctx context.Context, tenant, ref string) (string, error) {
	record, e := r.state.Get(ctx, "transaction", ref)
	if e != nil {
		return "", pa.ErrUnavailable
	}
	var transaction pa.Transaction
	if !record.Active || record.Subject != tenant || record.RequestID != ref || json.Unmarshal(record.Value, &transaction) != nil || transaction.Tenant != tenant || transaction.Context.TransactionRef != ref {
		return "", pa.ErrUnavailable
	}
	return transaction.Stage, nil
}

func (p *PrivateGateway) HolderContext(ctx context.Context, holder, ref string) (pa.Context, error) {
	if holder == p.gateway.account {
		return pa.Context{}, pa.ErrAccess
	}
	return p.Service.HolderContext(ctx, holder, ref)
}
func (p *PrivateGateway) Select(ctx context.Context, holder, ref, digest string) (pa.Handoff, error) {
	if holder == p.gateway.account {
		return pa.Handoff{}, pa.ErrAccess
	}
	return p.Service.Select(ctx, holder, ref, digest)
}
func (p *PrivateGateway) Decline(ctx context.Context, holder, ref string) (pa.Created, error) {
	if holder == p.gateway.account {
		return pa.Created{}, pa.ErrAccess
	}
	return p.Service.Decline(ctx, holder, ref)
}
