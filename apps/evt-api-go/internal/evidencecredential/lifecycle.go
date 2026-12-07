package evidencecredential

import (
	"context"
	"encoding/base64"
	"encoding/json"

	"github.com/google/uuid"
)

// Lifecycle preserves the original review's adjudication time. Renewal extends
// credential validity under current authority; it does not attest that the role
// facts have been checked again or remained unchanged since that attestation.
// These optional signed application claims do not change the SD-JWT VC format.
type Lifecycle struct {
	Action                string `json:"action"`
	ParentID              string `json:"parent_id"`
	RootID                string `json:"root_id"`
	ParentSHA256          string `json:"parent_sha256"`
	OriginalAdjudicatedAt int64  `json:"original_adjudicated_at"`
}

func (l Lifecycle) valid(c Claims) bool {
	_, parentErr := uuid.Parse(l.ParentID)
	_, rootErr := uuid.Parse(l.RootID)
	return (l.Action == "RENEW" || l.Action == "SUPERSEDE") && parentErr == nil && rootErr == nil &&
		l.ParentID != c.ID && l.RootID != c.ID && digestValid(l.ParentSHA256) &&
		l.OriginalAdjudicatedAt > 0 && c.IssuedAt != nil && l.OriginalAdjudicatedAt <= c.IssuedAt.Unix()
}

// RenewLocked is an internal signing primitive, never an authorization endpoint.
// The backend must first lock and resolve the committed parent, approve the
// technical lifecycle operation under current delegation and holder consent,
// allocate a new status index, and then atomically persist the new artifact and
// any supersession/revocation. Neither this return value nor signing alone proves
// a committed renewal. The original artifact and adjudication remain unchanged.
// The parent may have expired; a revoked/disqualified parent cannot be renewed.
func RenewLocked(ctx context.Context, p Prepared, parent Facts, action string, signer Signer) (Claims, string, error) {
	previous := parent.Claims
	if (action != "RENEW" && action != "SUPERSEDE") || !previous.valid() ||
		parent.OriginalAdjudicatedAt.IsZero() || parent.OriginalAdjudicatedAt.Unix() <= 0 ||
		parent.OriginalAdjudicatedAt.Unix() > previous.IssuedAt.Unix() ||
		!parent.KnownStatus || parent.ClaimRevoked || !parent.BindingValid || !digestValid(parent.TokenDigest) ||
		!parent.Key.valid(previous.IssuedAt.Time) || previous.CredentialFingerprint != parent.Key.Fingerprint ||
		parent.Snapshot != p.Snapshot || parent.Manifest != p.Manifest ||
		previous.Evidence.SnapshotDigest != Digest([]byte(parent.Snapshot)) ||
		previous.Evidence.ManifestDigest != Digest([]byte(parent.Manifest)) ||
		p.Now.Before(previous.IssuedAt.Time) || previous.Confirmation == nil || previous.Status == nil ||
		p.HolderPublicKey == nil || p.HolderPublicKey.N == nil || p.Status == nil ||
		previous.Confirmation.JWK["kty"] != "RSA" || previous.Confirmation.JWK["e"] != "AQAB" ||
		previous.Confirmation.JWK["n"] != base64.RawURLEncoding.EncodeToString(p.HolderPublicKey.N.Bytes()) ||
		p.Status.List.URI != previous.Status.List.URI || p.Status.List.Index == previous.Status.List.Index {
		return Claims{}, "", ErrIneligible
	}
	oldContext, newContext := previous.Evidence, p.Context
	// Current issuer authority can legitimately be represented by a later journal
	// position/grant; the claim, evidence and original reviewer decision cannot.
	oldContext.AuthorityGrantID, newContext.AuthorityGrantID = "", ""
	oldContext.AuthorityPosition, newContext.AuthorityPosition = 0, 0
	before, err := json.Marshal(previous.Employment)
	if err != nil {
		return Claims{}, "", ErrIneligible
	}
	after, err := json.Marshal(p.Employment)
	if err != nil || oldContext != newContext || string(before) != string(after) {
		return Claims{}, "", ErrIneligible
	}
	lineage := &Lifecycle{Action: action, ParentID: previous.ID, RootID: previous.ID,
		ParentSHA256: parent.TokenDigest, OriginalAdjudicatedAt: parent.OriginalAdjudicatedAt.Unix()}
	if previous.Lifecycle != nil {
		if previous.Lifecycle.OriginalAdjudicatedAt != parent.OriginalAdjudicatedAt.Unix() {
			return Claims{}, "", ErrIneligible
		}
		lineage.RootID = previous.Lifecycle.RootID
	}
	// Reuse the one issuance/profile/authority/signing implementation. No second
	// cryptographic engine or synthetic-to-genuine classification override.
	return issueLocked(ctx, p, signer, lineage)
}
