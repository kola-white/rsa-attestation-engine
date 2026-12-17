// Package lifecyclecontrol is an owner-only invocation boundary, not a new
// issuance engine or consent channel. Installed evidence comes from actual
// existing owner/holder decisions; database authority is independently resolved.
package lifecyclecontrol

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/authority"
	db "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/db"
	ec "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/evidencecredential"
)

var ErrDenied = errors.New("lifecycle_operation_denied")

type Plan struct {
	Version         int                   `json:"version"`
	Operation       db.LifecycleOperation `json:"operation"`
	RootID          string                `json:"rootID"`
	SubjectID       string                `json:"subjectID"`
	ParentDigest    string                `json:"parentDigest"`
	ClaimDigest     string                `json:"claimDigest"`
	ManifestDigest  string                `json:"manifestDigest"`
	AuthorizationID string                `json:"authorizationID"`
	Owner           string                `json:"owner"`
	ConsentSHA256   string                `json:"consentSHA256"`
	MandateSHA256   string                `json:"mandateSHA256"`
	From            time.Time             `json:"from"`
	Until           time.Time             `json:"until"`
	Lineage         []string              `json:"lineage,omitempty"`
}
type Installation struct {
	Actor     string `json:"actor"`
	Owner     string `json:"owner"`
	SubjectID string `json:"subjectID"`
	Disabled  bool   `json:"disabled"`
}
type ConsentRecord struct {
	OperationID string     `json:"operation_id"`
	Action      string     `json:"action"`
	Parent      string     `json:"parent_credential"`
	Root        string     `json:"root_credential"`
	Combined    string     `json:"parent_and_root_credential"`
	Holder      string     `json:"attributable_holder"`
	Actor       string     `json:"technical_executor"`
	Reply       string     `json:"actual_reply"`
	Reference   string     `json:"response_reference"`
	Scope       string     `json:"consented_scope"`
	State       string     `json:"state"`
	Withdrawn   bool       `json:"withdrawn"`
	Until       *time.Time `json:"valid_until,omitempty"`
	Lineage     []string   `json:"lineage,omitempty"`
}

// Mandate is a protected, attributable execution record pinned by the installed
// plan. It must include the actual retained owner instruction, not just a URI.
type Mandate struct {
	Owner             string    `json:"owner"`
	Actor             string    `json:"actor"`
	OperationID       string    `json:"operation_id"`
	Parent            string    `json:"parent_credential"`
	Root              string    `json:"root_credential"`
	Action            string    `json:"action"`
	AuthorizationID   string    `json:"authorization_id"`
	ConsentSHA256     string    `json:"consent_sha256"`
	OwnerInstruction  string    `json:"owner_instruction"`
	InstructionSHA256 string    `json:"instruction_sha256"`
	Withdrawn         bool      `json:"withdrawn"`
	From              time.Time `json:"from"`
	Until             time.Time `json:"until"`
}

func Digest(b []byte) string { d := sha256.Sum256(b); return hex.EncodeToString(d[:]) }
func digest(v string) bool {
	b, e := hex.DecodeString(v)
	return e == nil && len(b) == 32 && strings.ToLower(v) == v
}
func id(v string) bool { u, e := uuid.Parse(v); return e == nil && u != uuid.Nil && u.String() == v }

// Validate consumes existing recorded human evidence. The trusted installation
// pins its exact bytes and actor/holder mapping; incoming callers cannot install
// their own approval, roots, consent or issuer authority. Reconcile may retrieve
// an old result after expiry/withdrawal but can never execute a new mutation.
func Validate(p Plan, installed Installation, consent, mandate []byte, now time.Time, reconcile bool) error {
	op := p.Operation
	if p.Version != 1 || !id(op.ID) || !id(op.GrantID) || !id(op.ParentID) || !id(p.RootID) || !id(p.SubjectID) || p.SubjectID != installed.SubjectID || p.Owner != installed.Owner || op.Actor != installed.Actor || op.Actor == "" || p.Owner == "" || !digest(p.ParentDigest) || !digest(p.ClaimDigest) || !digest(p.ManifestDigest) || p.AuthorizationID == "" || !digest(p.ConsentSHA256) || !digest(p.MandateSHA256) || Digest(consent) != p.ConsentSHA256 || Digest(mandate) != p.MandateSHA256 || !p.Until.After(p.From) || p.Until.Sub(p.From) > 15*time.Minute {
		return ErrDenied
	}
	if op.Action != "RENEW" && op.Action != "SUPERSEDE" && op.Action != "WITHDRAW_DERIVED" {
		return ErrDenied
	}
	if op.Action != "RENEW" && op.ParentID == p.RootID {
		return ErrDenied
	}
	if !reconcile && (installed.Disabled || now.Before(p.From) || !now.Before(p.Until)) {
		return ErrDenied
	}
	var c ConsentRecord
	var m Mandate
	if json.Unmarshal(consent, &c) != nil || json.Unmarshal(mandate, &m) != nil {
		return ErrDenied
	}
	if c.Parent == "" && c.Root == "" && op.ParentID == p.RootID {
		c.Parent = c.Combined
		c.Root = c.Combined
	}
	reply := map[string]string{"RENEW": "I consent to this exact renewal", "SUPERSEDE": "I consent to this exact supersession", "WITHDRAW_DERIVED": "I consent to this exact derived-lineage withdrawal"}[op.Action]
	if c.OperationID != op.ID || c.Action != op.Action || c.Parent != op.ParentID || c.Root != p.RootID || c.Actor != installed.Actor || (c.Holder != p.Owner && !strings.HasPrefix(c.Holder, p.Owner+";")) || c.Reply != reply || c.Reference == "" || c.Scope == "" || c.State != "CONSENT_RECORDED_OPERATION_NOT_EXECUTED" {
		return ErrDenied
	}
	if !reconcile && (c.Withdrawn || (c.Until != nil && !now.Before(*c.Until))) {
		return ErrDenied
	}
	if m.Owner != p.Owner || m.Actor != op.Actor || m.OperationID != op.ID || m.Parent != op.ParentID || m.Root != p.RootID || m.Action != op.Action || m.AuthorizationID != p.AuthorizationID || m.ConsentSHA256 != p.ConsentSHA256 || len(m.OwnerInstruction) < 100 || Digest([]byte(m.OwnerInstruction)) != m.InstructionSHA256 || !m.Until.After(m.From) || m.From.After(p.From) || m.Until.Before(p.Until) {
		return ErrDenied
	}
	if !reconcile && (m.Withdrawn || now.Before(m.From) || !now.Before(m.Until)) {
		return ErrDenied
	}
	if op.Action == "WITHDRAW_DERIVED" {
		if len(p.Lineage) == 0 || len(p.Lineage) > 32 {
			return ErrDenied
		}
		seen := map[string]bool{}
		for _, v := range p.Lineage {
			if !id(v) || v == p.RootID || seen[v] {
				return ErrDenied
			}
			seen[v] = true
		}
		if !seen[op.ParentID] {
			return ErrDenied
		}
		approved := append([]string(nil), c.Lineage...)
		actual := append([]string(nil), p.Lineage...)
		sort.Strings(approved)
		sort.Strings(actual)
		if strings.Join(approved, ",") != strings.Join(actual, ",") {
			return ErrDenied
		}
	}
	return nil
}

type Service struct {
	DB     *db.DB
	Engine *db.IssuanceEngine
}

func pin(ctx context.Context, tx pgx.Tx) (string, error) {
	var names []string
	if e := tx.QueryRow(ctx, `SELECT ARRAY(SELECT x FROM unnest(current_schemas(false)) x WHERE x<>'pg_catalog' AND x NOT LIKE 'pg_temp%')`).Scan(&names); e != nil || len(names) != 1 {
		return "", ErrDenied
	}
	_, e := tx.Exec(ctx, `SELECT set_config('search_path',format('pg_catalog,%I,pg_temp',$1::text),true)`, names[0])
	return names[0], e
}
func qualified(query, schema string) string {
	return strings.ReplaceAll(query, "public.", pgx.Identifier{schema}.Sanitize()+".")
}

type Outcome struct {
	Issued     db.IssuanceResult `json:"issued,omitempty"`
	Withdrawn  bool              `json:"withdrawn"`
	Reconciled bool              `json:"reconciled"`
}

func (s Service) Run(ctx context.Context, p Plan, installed Installation, consent, mandate []byte, mode string) (Outcome, error) {
	if mode != "execute" && mode != "reconcile" && mode != "check" {
		return Outcome{}, ErrDenied
	}
	if e := Validate(p, installed, consent, mandate, time.Now().UTC(), mode == "reconcile"); e != nil {
		return Outcome{}, e
	}
	if s.DB == nil || s.Engine == nil {
		return Outcome{}, ErrDenied
	}
	if mode == "check" {
		if e := s.check(ctx, p); e != nil {
			return Outcome{}, e
		}
		if p.Operation.Action != "WITHDRAW_DERIVED" {
			e := s.DB.WithTx(ctx, func(tx pgx.Tx) error {
				if _, e := pin(ctx, tx); e != nil {
					return e
				}
				ok, e := db.ActiveEvidenceSigningCredential(ctx, tx, s.Engine.Signer)
				if e != nil || !ok {
					return ErrDenied
				}
				return nil
			})
			if e != nil {
				return Outcome{}, e
			}
		}
		return Outcome{}, nil
	}
	if p.Operation.Action == "WITHDRAW_DERIVED" {
		e := s.withdraw(ctx, p, mode == "reconcile")
		return Outcome{Withdrawn: e == nil, Reconciled: mode == "reconcile"}, e
	}
	if mode == "reconcile" {
		r, found, e := s.Engine.ReconcileLifecycle(ctx, p.Operation)
		if e != nil || !found {
			return Outcome{}, ErrDenied
		}
		return Outcome{Issued: r, Reconciled: true}, nil
	}
	r, e := s.execute(ctx, p)
	if e == nil {
		e = s.DB.WithTx(ctx, func(tx pgx.Tx) error {
			schema, e := pin(ctx, tx)
			if e != nil {
				return e
			}
			_, e = tx.Exec(ctx, qualified(`UPDATE public.portable_lifecycle_grants SET revoked_at=clock_timestamp(),revoked_by=$3,revocation_reason=$4 WHERE grant_id=$1 AND operation_id=$2 AND revoked_at IS NULL`, schema), p.Operation.GrantID, p.Operation.ID, p.Owner, "COMPLETED:"+p.Operation.ID)
			return e
		})
	}
	return Outcome{Issued: r}, e
}

func selection(ctx context.Context, tx pgx.Tx, p Plan, schema string) (string, error) {
	var employer, selected string
	if e := tx.QueryRow(ctx, qualified(`SELECT signed_claims->'evidence_binding'->>'employer_id' FROM public.evidence_issued_credentials WHERE credential_id=$1 AND revoked_at IS NULL`, schema), p.RootID).Scan(&employer); e != nil {
		return "", ErrDenied
	}
	if e := tx.QueryRow(ctx, qualified(`SELECT public.portable_issuance_authorization($1)`, schema), employer).Scan(&selected); e != nil || selected != p.AuthorizationID {
		return "", ErrDenied
	}
	return employer, nil
}
func currentAuthority(ctx context.Context, tx pgx.Tx, p Plan, schema string) error {
	employer, e := selection(ctx, tx, p, schema)
	if e != nil {
		return e
	}
	snapshot, e := db.LoadBoundedAuthoritySnapshot(ctx, tx)
	if e != nil {
		return ErrDenied
	}
	bound, e := authority.SelectAuthorization(snapshot, p.AuthorizationID)
	if e != nil {
		return ErrDenied
	}
	var now time.Time
	if tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now) != nil {
		return ErrDenied
	}
	result, e := ec.AuthorityAt(ctx, bound, employer, now)
	if e != nil || result.Decision != authority.AuthorityAuthorized {
		return ErrDenied
	}
	return nil
}

// Check reuses the genuine fact resolver and current governed authority. Neither
// an operational login nor a local owner decision creates issuer authority.
func (s Service) check(ctx context.Context, p Plan) error {
	if s.DB == nil || s.Engine == nil {
		return ErrDenied
	}
	return s.Engine.WithFacts(ctx, p.ParentDigest, func(f ec.Facts) error {
		if f.Claims.ID != p.Operation.ParentID || f.Claims.Subject != p.SubjectID || f.Claims.Evidence.SnapshotDigest != p.ClaimDigest || f.Claims.Evidence.ManifestDigest != p.ManifestDigest || !f.BindingValid || !f.KnownStatus {
			return ErrDenied
		}
		root := f.Claims.ID
		if f.Claims.Lifecycle != nil {
			root = f.Claims.Lifecycle.RootID
		}
		if root != p.RootID {
			return ErrDenied
		}
		if p.Operation.Action != "WITHDRAW_DERIVED" && f.ClaimRevoked {
			return ErrDenied
		}
		selected, e := authority.SelectAuthorization(f.Authority, p.AuthorizationID)
		if e != nil {
			return ErrDenied
		}
		result, e := ec.AuthorityAt(ctx, selected, f.Claims.Evidence.EmployerID, f.EvaluatedAt)
		if e != nil || result.Decision != authority.AuthorityAuthorized {
			return ErrDenied
		}
		return nil
	})
}

// Establish creates only the already validated operation-specific mandate row.
// It does not prepare/sign/allocate or reproduce the lifecycle transaction.
func (s Service) establish(ctx context.Context, p Plan) error {
	if p.Operation.Action == "WITHDRAW_DERIVED" {
		return s.check(ctx, p)
	}
	if e := s.check(ctx, p); e != nil {
		return e
	}
	return s.DB.WithTx(ctx, func(tx pgx.Tx) error {
		schema, e := pin(ctx, tx)
		if e != nil {
			return e
		}
		if _, e := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1||'.portable-lifecycle:'||$2::text,0))`, schema, p.Operation.ID); e != nil {
			return e
		}
		if e = currentAuthority(ctx, tx, p, schema); e != nil {
			return e
		}
		var stamp time.Time
		if e := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&stamp); e != nil || stamp.Before(p.From) || !stamp.Before(p.Until) {
			return ErrDenied
		}
		eligible, e := db.ActiveEvidenceSigningCredential(ctx, tx, s.Engine.Signer)
		if e != nil || !eligible {
			return ErrDenied
		}
		var n int
		if e := tx.QueryRow(ctx, qualified(`SELECT count(*) FROM public.portable_lifecycle_grants WHERE operation_id=$1`, schema), p.Operation.ID).Scan(&n); e != nil {
			return e
		}
		if n > 0 {
			var matches bool
			e := tx.QueryRow(ctx, qualified(`SELECT grant_id=$2 AND parent_id=$3 AND action=$4 AND actor=$5 AND authorization_id=$6 AND claim_digest=$7 AND manifest_digest=$8 AND technical_mandate_ref=$9 AND holder_consent_ref=$10 AND established_by=$11 AND valid_from=$12 AND valid_until=$13 AND revoked_at IS NULL FROM public.portable_lifecycle_grants WHERE operation_id=$1`, schema), p.Operation.ID, p.Operation.GrantID, p.Operation.ParentID, p.Operation.Action, p.Operation.Actor, p.AuthorizationID, p.ClaimDigest, p.ManifestDigest, "sha256:"+p.MandateSHA256, "sha256:"+p.ConsentSHA256, p.Owner, p.From, p.Until).Scan(&matches)
			if e != nil || !matches {
				return ErrDenied
			}
			return nil
		}
		_, e = tx.Exec(ctx, qualified(`INSERT INTO public.portable_lifecycle_grants(grant_id,operation_id,parent_id,action,actor,authorization_id,claim_digest,manifest_digest,technical_mandate_ref,holder_consent_ref,established_by,valid_from,valid_until) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`, schema), p.Operation.GrantID, p.Operation.ID, p.Operation.ParentID, p.Operation.Action, p.Operation.Actor, p.AuthorizationID, p.ClaimDigest, p.ManifestDigest, "sha256:"+p.MandateSHA256, "sha256:"+p.ConsentSHA256, p.Owner, p.From, p.Until)
		return e
	})
}
func (s Service) execute(ctx context.Context, p Plan) (db.IssuanceResult, error) {
	if p.Operation.Action == "WITHDRAW_DERIVED" {
		return db.IssuanceResult{}, ErrDenied
	}
	// Reconcile the original operation before any new grant/signing attempt.
	if r, found, e := s.Engine.ReconcileLifecycle(ctx, p.Operation); e != nil {
		return r, e
	} else if found {
		return r, nil
	}
	if e := s.establish(ctx, p); e != nil {
		return db.IssuanceResult{}, e
	}
	return s.Engine.ApplyLifecycle(ctx, p.Operation)
}

// Withdraw uses the existing lineage mutation, never root withdrawal. Its exact
// operation marker is retained in the existing immutable revocation history;
// a lost response is reconciled against the same marker, not replayed blindly.
func (s Service) withdraw(ctx context.Context, p Plan, reconcile bool) error {
	if p.Operation.Action != "WITHDRAW_DERIVED" || p.Operation.ParentID == p.RootID {
		return ErrDenied
	}
	if !reconcile {
		if e := s.check(ctx, p); e != nil {
			return e
		}
	}
	marker := "LIFECYCLE-WITHDRAWAL:" + p.Operation.ID + ":" + p.ConsentSHA256
	return s.DB.WithTx(ctx, func(tx pgx.Tx) error {
		schema, e := pin(ctx, tx)
		if e != nil {
			return e
		}
		if _, e := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1||'.portable-lifecycle:'||$2::text,0))`, schema, p.Operation.ID); e != nil {
			return e
		}
		if !reconcile {
			if _, e = selection(ctx, tx, p, schema); e != nil {
				return e
			}
		}
		if _, e := tx.Exec(ctx, qualified(`SELECT 1 FROM public.portable_status_cohort WHERE singleton FOR UPDATE`, schema)); e != nil {
			return e
		}
		if !reconcile {
			if e = currentAuthority(ctx, tx, p, schema); e != nil {
				return e
			}
		}
		var stamp time.Time
		if e := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&stamp); e != nil || (!reconcile && (stamp.Before(p.From) || !stamp.Before(p.Until))) {
			return ErrDenied
		}
		var rootLive bool
		if e := tx.QueryRow(ctx, qualified(`SELECT revoked_at IS NULL FROM public.evidence_issued_credentials WHERE credential_id=$1 FOR SHARE`, schema), p.RootID).Scan(&rootLive); e != nil || (!rootLive && !reconcile) {
			return ErrDenied
		}
		rows, e := tx.Query(ctx, qualified(`WITH RECURSIVE lineage AS (SELECT credential_id,parent_id,root_id,revoked_at,revoked_by,revocation_reason FROM public.portable_lifecycle_receipts WHERE credential_id=$1 UNION ALL SELECT c.credential_id,c.parent_id,c.root_id,c.revoked_at,c.revoked_by,c.revocation_reason FROM public.portable_lifecycle_receipts c JOIN lineage l ON c.parent_id=l.credential_id) SELECT credential_id::text,root_id::text,revoked_at IS NOT NULL,coalesce(revoked_by,''),coalesce(revocation_reason,'') FROM lineage`, schema), p.Operation.ParentID)
		if e != nil {
			return e
		}
		defer rows.Close()
		ids := []string{}
		all := true
		matched := false
		for rows.Next() {
			var id, root, actor, reason string
			var revoked bool
			if rows.Scan(&id, &root, &revoked, &actor, &reason) != nil || root != p.RootID {
				return ErrDenied
			}
			ids = append(ids, id)
			all = all && revoked
			if reason == marker {
				if actor != p.Operation.Actor {
					return ErrDenied
				}
				matched = true
			}
		}
		if rows.Err() != nil {
			return rows.Err()
		}
		expected := append([]string(nil), p.Lineage...)
		sort.Strings(ids)
		sort.Strings(expected)
		if strings.Join(ids, ",") != strings.Join(expected, ",") {
			return ErrDenied
		}
		if all && matched {
			return nil
		}
		if reconcile || all {
			return ErrDenied
		}
		if _, e := tx.Exec(ctx, qualified(`SELECT public.revoke_bound_credential($1,$2,$3)`, schema), p.Operation.ParentID, p.Operation.Actor, marker); e != nil {
			return e
		}
		return nil
	})
}
