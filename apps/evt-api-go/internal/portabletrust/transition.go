package portabletrust

import (
	"errors"
	"reflect"
)

type TransitionCheckpoints struct {
	Previous []byte `json:"previous"`
	Next     []byte `json:"next"`
}

// TransitionAnchor is explicit verifier-owner preparation, never a verification
// fallback. Both pins are independently installed operator configuration. It
// authenticates retained history, the exact final predecessor pair, and the
// first current successor pair. The caller must retain the old record/archive;
// this function cannot mutate installed state, change a pin or grant authority.
func TransitionAnchor(checkpoint []byte, before, after Input, oldTrust, oldStatus, trust, status string) (TransitionCheckpoints, error) {
	invalid := errors.New("governed anchor transition unavailable")
	p := after.Policy
	p.MinTrustVersion = before.Policy.MinTrustVersion
	p.MinStatusVersion = before.Policy.MinStatusVersion
	if before.Credential != "" || after.Credential != "" || before.Trust != nil || before.Status != nil || after.Trust != nil || after.Status != nil || !reflect.DeepEqual(p, before.Policy) || after.Policy.MinTrustVersion < before.Policy.MinTrustVersion || after.Policy.MinStatusVersion < before.Policy.MinStatusVersion || before.Anchor.Issuer != after.Anchor.Issuer || before.Anchor.Synthetic != after.Anchor.Synthetic || before.Anchor.KID == after.Anchor.KID || before.Anchor.Key.N == after.Anchor.Key.N {
		return TransitionCheckpoints{}, invalid
	}
	state, e := RestoreProfileCheckpoint(checkpoint, before)
	if e != nil {
		return TransitionCheckpoints{}, invalid
	}
	retainedTrust := state.cached(scope(before) + "/trust")
	var m Manifest
	if jwtPayload(retainedTrust, before.Anchor.Key, "cvera-trust-material+jwt", &m) != nil {
		return TransitionCheckpoints{}, invalid
	}
	retainedStatus := state.cached(scope(before) + "/status/" + m.Status.URI)
	retained, e := InspectPublication(retainedTrust, retainedStatus, before.Anchor, before.Policy, true)
	if e != nil {
		return TransitionCheckpoints{}, invalid
	}
	// The publisher has already moved to the independently installed successor.
	// Its exact final predecessor is historical continuity evidence, not a current
	// reliance result. Resumption must not require signing a fresh old-root pair.
	old, e := InspectPublication(oldTrust, oldStatus, before.Anchor, before.Policy, true)
	if e != nil || !transitionAdvances(old, retained) || old.TrustVersion < before.Policy.MinTrustVersion || old.StatusVersion < before.Policy.MinStatusVersion {
		return TransitionCheckpoints{}, invalid
	}
	sc := scope(before)
	if !state.retain(sc+"/trust", oldTrust, old.TrustVersion, old.TrustIat, before.Policy.MinTrustVersion) || state.retainStatus(sc+"/trust", oldTrust, sc+"/status/"+old.StatusURI, oldStatus, old.StatusVersion, old.StatusIat, before.Policy.MinStatusVersion) != "RETAINED" {
		return TransitionCheckpoints{}, invalid
	}
	// The new independently installed profile carries the cross-root floors
	// even for the existing holder client. A fresh namespace alone cannot
	// replace retained rollback knowledge from the predecessor.
	if after.Policy.MinTrustVersion <= old.TrustVersion || after.Policy.MinStatusVersion <= old.StatusVersion {
		return TransitionCheckpoints{}, invalid
	}
	next, e := InspectPublication(trust, status, after.Anchor, after.Policy, false)
	if e != nil || old.TrustVersion != old.StatusVersion || next.TrustVersion != next.StatusVersion || next.TrustVersion <= old.TrustVersion || !transitionAdvances(next, old) {
		return TransitionCheckpoints{}, invalid
	}
	var previousManifest, nextManifest Manifest
	if jwtPayload(oldTrust, before.Anchor.Key, "cvera-trust-material+jwt", &previousManifest) != nil || jwtPayload(trust, after.Anchor.Key, "cvera-trust-material+jwt", &nextManifest) != nil || previousManifest.Status.URI != nextManifest.Status.URI || previousManifest.Status.Issuer != nextManifest.Status.Issuer || previousManifest.CredentialIssuer != nextManifest.CredentialIssuer || previousManifest.VCT != nextManifest.VCT {
		return TransitionCheckpoints{}, invalid
	}
	nextState := NewState()
	if _, e = ObservePublication(trust, status, after.Anchor, after.Policy, nextState); e != nil {
		return TransitionCheckpoints{}, invalid
	}
	oldRaw, e := state.Snapshot()
	if e != nil {
		return TransitionCheckpoints{}, invalid
	}
	newRaw, e := nextState.Snapshot()
	if e != nil {
		return TransitionCheckpoints{}, invalid
	}
	return TransitionCheckpoints{Previous: oldRaw, Next: newRaw}, nil
}

func transitionAdvances(next, old PublicationMetadata) bool {
	if next.StatusURI != old.StatusURI || next.StatusIssuer != old.StatusIssuer || next.TrustVersion < old.TrustVersion || next.StatusVersion < old.StatusVersion || next.TrustIat < old.TrustIat || next.StatusIat < old.StatusIat || len(next.StatusBits) != len(old.StatusBits) {
		return false
	}
	for i, b := range old.StatusBits {
		if b&^next.StatusBits[i] != 0 {
			return false
		}
	}
	return true
}
