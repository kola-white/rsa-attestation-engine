package connectorapp

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"io"
	"path/filepath"

	"github.com/google/uuid"
	cs "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorstate"
	pt "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/portabletrust"
	pa "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/presentationaccess"
	rs "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/reviewersample"
)

// This protected operator configuration is never accepted from a request,
// header, OAuth client metadata or tool argument. A disabled profile retains
// the account tombstone, so it cannot fall back to the genuine trust domain.
type ReviewerSampleConfig struct {
	Enabled          bool   `json:"enabled"`
	Account          string `json:"account"`
	FixtureFile      string `json:"fixtureFile"`
	InstallationFile string `json:"installationFile"`
	StateKey         string `json:"stateKey"`
	ReferenceKey     string `json:"referenceKey"`
}

func validateSampleConfig(f FileConfig, c loaded) error {
	s := f.ReviewerSample
	if s == nil {
		return nil
	}
	id, e := uuid.Parse(s.Account)
	if e != nil || id == uuid.Nil || id.String() != s.Account {
		return ErrConfig
	}
	if !filepath.IsAbs(s.FixtureFile) || !filepath.IsAbs(s.InstallationFile) || s.FixtureFile == s.InstallationFile {
		return ErrConfig
	}
	keys := [][]byte{c.stateKey, c.oauthSecret, c.referenceKey}
	for _, raw := range []string{s.StateKey, s.ReferenceKey} {
		k, e := base64.RawURLEncoding.DecodeString(raw)
		if e != nil || len(k) != 32 {
			return ErrConfig
		}
		for _, prior := range keys {
			if bytes.Equal(k, prior) {
				return ErrConfig
			}
		}
		keys = append(keys, k)
	}
	return nil
}

func loadSample(c loaded) (*rs.Fixture, []byte, []byte, error) {
	s := c.file.ReviewerSample
	if s == nil || !s.Enabled {
		return nil, nil, nil, ErrConfig
	}
	raw, e := privateRead(s.FixtureFile, 65536)
	if e != nil {
		return nil, nil, nil, ErrConfig
	}
	root, e := pt.KeyRSA(c.file.Trust.Anchor.Key)
	if e != nil {
		return nil, nil, nil, ErrConfig
	}
	f, e := rs.Parse(raw, root, &c.signer.PublicKey)
	if e != nil {
		return nil, nil, nil, ErrConfig
	}
	a, _ := base64.RawURLEncoding.DecodeString(s.StateKey)
	b, _ := base64.RawURLEncoding.DecodeString(s.ReferenceKey)
	return f, a, b, nil
}

// A separate, read-only mounted operator receipt prevents restored DB state
// or loss of all namespace markers from authorizing automatic installation.
type SampleInstallation struct {
	Profile            string `json:"profile"`
	InstallationSHA256 string `json:"installationSHA256"`
	Committed          bool   `json:"committed"`
}

func sampleAdmission(path string, marker func() string) func() bool {
	return func() bool {
		raw, e := privateRead(path, 1024)
		if e != nil {
			return false
		}
		d := json.NewDecoder(bytes.NewReader(raw))
		d.DisallowUnknownFields()
		var r SampleInstallation
		return d.Decode(&r) == nil && d.Decode(new(any)) == io.EOF && r.Profile == rs.Profile && r.Committed && r.InstallationSHA256 != "" && r.InstallationSHA256 == marker()
	}
}

// ReviewerSampleOperator constructs only the bounded sample namespace using
// the existing runtime DB permissions. It has no issuer/evidence mutation API.
// Installation is explicit; API startup never calls this function.
func ReviewerSampleOperator(ctx context.Context, path string, db *sql.DB) (*rs.Runtime, error) {
	c, e := load(path)
	if e != nil || c.file.ReviewerSample == nil {
		return nil, ErrConfig
	}
	f, a, b, e := loadSample(c)
	if e != nil {
		return nil, ErrConfig
	}
	state, e := cs.NewSQL(db, c.stateKey, c.file.Epoch)
	if e != nil {
		return nil, ErrConfig
	}
	spec := c.file.ReviewerSample
	active := func(ctx context.Context, account string) bool {
		if !EpochAllowed(c.file) || !state.Ready(ctx, pa.Genuine) {
			return false
		}
		var ok bool
		return state.QueryRowContext(ctx, `SELECT status='active' FROM public.domain_users WHERE id=$1::uuid`, account).Scan(&ok) == nil && ok
	}
	marker := ""
	r, e := rs.New(rs.Config{Enabled: spec.Enabled, Account: spec.Account, Origin: c.file.Origin, Base: state, StateKey: a, ReferenceKey: b, Fixture: f, AccountActive: active, Admission: sampleAdmission(spec.InstallationFile, func() string { return marker }), Lookup: func(context.Context, string) (pa.Recipient, error) { return pa.Recipient{}, pa.ErrAccess }})
	if e != nil {
		return nil, ErrConfig
	}
	marker, _ = r.Summary()["installation_sha256"].(string)
	return r, nil
}
