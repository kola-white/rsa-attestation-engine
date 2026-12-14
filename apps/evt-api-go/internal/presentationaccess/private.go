package presentationaccess

import (
	"context"
)

// HolderContext is private authenticated UI data. Seeing a request does not
// authorize disclosure; only selection of this account's recorded credential
// can produce its scoped transfer capability.
func (s *Service) HolderContext(ctx context.Context, holder, ref string) (Context, error) {
	if e := s.ready(ctx); e != nil {
		return Context{}, e
	}
	if holder == "" || !refPattern.MatchString(ref) {
		return Context{}, ErrUnavailable
	}
	r, e := s.cfg.State.Get(ctx, "transaction", ref)
	var t Transaction
	if e != nil || !r.Active || decode(r.Value, &t) != nil || r.Subject != t.Tenant || r.RequestID != ref || t.Context.TransactionRef != ref || (t.Holder != "" && t.Holder != holder) {
		return Context{}, ErrUnavailable
	}
	if t.Context.Expires <= s.cfg.Now().Unix() {
		return Context{}, ErrExpired
	}
	return t.Context, nil
}

// Decline cancels only this holder's selected transaction. It cannot revoke an
// issued credential, alter human adjudication, or erase an already disclosed
// completed result. A submitted-but-unverified private proof is deleted.
func (s *Service) Decline(ctx context.Context, holder, ref string) (Created, error) {
	if holder == "" || !refPattern.MatchString(ref) {
		return Created{}, ErrUnavailable
	}
	tx, e := s.cfg.State.Begin(ctx)
	if e != nil {
		return Created{}, ErrState
	}
	defer s.cfg.State.Rollback(tx)
	r, e := s.cfg.State.Get(tx, "transaction", ref)
	var t Transaction
	if e != nil || !r.Active || decode(r.Value, &t) != nil || t.Holder != holder || r.Subject != t.Tenant || r.RequestID != ref || t.Context.TransactionRef != ref {
		return Created{}, ErrUnavailable
	}
	if t.Stage == "DECLINED" {
		return s.created(t), nil
	}
	if t.Stage != "HOLDER_SELECTED" && t.Stage != "SUBMITTED" {
		return Created{}, ErrConflict
	}
	if t.Stage == "HOLDER_SELECTED" {
		if e = s.cfg.State.Invalidate(tx, "holder_transfer", digest(t.TransferToken)); e != nil {
			return Created{}, ErrState
		}
	}
	if t.PresentationRef != "" {
		if e = s.cfg.State.Delete(tx, "presentation", t.PresentationRef); e != nil {
			return Created{}, ErrState
		}
	}
	t.Stage = "DECLINED"
	t.TransferToken = ""
	t.PresentationRef = ""
	if e = s.save(tx, r, t); e != nil {
		return Created{}, e
	}
	if e = s.cfg.State.Commit(tx); e != nil {
		return Created{}, ErrState
	}
	return s.created(t), nil
}

// DeletePrivateReceipt deletes only a recipient's connector copy. Original
// credential/evidence/review records and the point-in-time replay ledger remain.
func (s *Service) DeletePrivateReceipt(ctx context.Context, account, ref string) error {
	if account == "" || !refPattern.MatchString(ref) {
		return ErrUnavailable
	}
	tx, e := s.cfg.State.Begin(ctx)
	if e != nil {
		return ErrState
	}
	defer s.cfg.State.Rollback(tx)
	r, e := s.cfg.State.Get(tx, "receipt", ref)
	var receipt privateReceipt
	if e != nil || !r.Active || decode(r.Value, &receipt) != nil || receipt.Account != account {
		return ErrUnavailable
	}
	if e = s.cfg.State.Delete(tx, "receipt", ref); e != nil {
		return ErrState
	}
	if e = s.cfg.State.Commit(tx); e != nil {
		return ErrState
	}
	return nil
}
