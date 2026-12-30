package reviewersample

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	ec "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/evidencecredential"
	hp "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/holderpresentation"
	pt "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/portabletrust"
	"io"
	"strings"
	"sync"
	"time"
)

const Profile = "cvera.marketplace.synthetic-participant.v1"
const sampleEmployer = "synthetic-reviewer-organization"
const rootIssuer = "https://reviewer-sample.cvera.invalid/root"
const trustURI = "https://reviewer-sample.cvera.invalid/trust"
const statusURI = "https://reviewer-sample.cvera.invalid/status"
const sampleNotice = "Synthetic demonstration only; no real person or human adjudication"

var ErrSample = errors.New("SYNTHETIC_REVIEWER_UNAVAILABLE")

// PrivateFixture is an explicit offline/operator artifact. No person, human
// adjudication or genuine authority is represented. Never marshal to a tool,
// HTTP response, log or source evidence; only Summary is public metadata.
type PrivateFixture struct {
	Version    int       `json:"version"`
	Profile    string    `json:"profile"`
	Generation string    `json:"generation"`
	Subject    string    `json:"subject"`
	From       time.Time `json:"from"`
	Until      time.Time `json:"until"`
	Credential string    `json:"credential"`
	RootKey    string    `json:"rootKey"`
	IssuerKey  string    `json:"issuerKey"`
	BrokerKey  string    `json:"brokerKey"`
	HolderKey  string    `json:"holderKey"`
}
type Fixture struct {
	private                      PrivateFixture
	root, issuer, broker, holder *rsa.PrivateKey
	trust                        pt.Input
	mu                           sync.Mutex
	lastIat                      int64
	material, status             *pt.Artifact
}

func keyPEM(k *rsa.PrivateKey) (string, error) {
	b, e := x509.MarshalPKCS8PrivateKey(k)
	if e != nil {
		return "", ErrSample
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: b})), nil
}
func parseKey(raw string) (*rsa.PrivateKey, error) {
	b, rest := pem.Decode([]byte(raw))
	if b == nil || b.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, ErrSample
	}
	v, e := x509.ParsePKCS8PrivateKey(b.Bytes)
	if e != nil {
		return nil, ErrSample
	}
	k, ok := v.(*rsa.PrivateKey)
	if !ok || k.Validate() != nil || k.N.BitLen() < 3072 || k.E != 65537 {
		return nil, ErrSample
	}
	return k, nil
}
func jwk(k *rsa.PrivateKey, kid string) pt.JWK {
	return pt.JWK{Kty: "RSA", N: base64.RawURLEncoding.EncodeToString(k.N.Bytes()), E: "AQAB", KID: kid, Alg: "RS256", Use: "sig", Ops: []string{"verify"}}
}
func sign(value any, k *rsa.PrivateKey, typ, kid string) (string, error) {
	raw, e := json.Marshal(value)
	if e != nil {
		return "", ErrSample
	}
	var c jwt.MapClaims
	if json.Unmarshal(raw, &c) != nil {
		return "", ErrSample
	}
	t := jwt.NewWithClaims(jwt.SigningMethodRS256, c)
	t.Header["typ"] = typ
	t.Header["kid"] = kid
	return t.SignedString(k)
}

// Generate has no DB/account/route/activation effect. It uses the existing
// credential schema with explicit sample markers under a distinct synthetic root.
func Generate(from, until time.Time) (PrivateFixture, error) {
	from = from.UTC().Truncate(time.Second)
	until = until.UTC().Truncate(time.Second)
	if from.IsZero() || !until.After(from) || until.Sub(from) > 90*24*time.Hour {
		return PrivateFixture{}, ErrSample
	}
	keys := make([]*rsa.PrivateKey, 4)
	for i := range keys {
		k, e := rsa.GenerateKey(rand.Reader, 3072)
		if e != nil {
			return PrivateFixture{}, ErrSample
		}
		keys[i] = k
	}
	root, issuer, broker, holder := keys[0], keys[1], keys[2], keys[3]
	subject := uuid.NewString()
	gen := strings.ReplaceAll(uuid.NewString(), "-", "")
	c := jwt.MapClaims{"iss": ec.Issuer, "sub": subject, "iat": from.Unix(), "nbf": from.Unix(), "exp": until.Unix(), "jti": uuid.NewString(), "vct": ec.VCT, "claim_type": "employment.role", "synthetic": true, "sample_notice": "Synthetic demonstration only; no real person or human adjudication", "employment": map[string]any{"employer_id": sampleEmployer, "employer_name": "Synthetic Sample Organization", "title": "Synthetic Sample Professional"}, "evidence_binding": map[string]any{"request_id": uuid.NewString(), "binding_id": uuid.NewString(), "case_id": "synthetic-sample-" + gen, "employer_id": sampleEmployer, "subject_id": subject, "request_version": 1, "snapshot_sha256": ec.Digest([]byte("sample:" + gen)), "manifest_id": uuid.NewString(), "manifest_sha256": ec.Digest([]byte("sample-manifest:" + gen)), "manual_policy": ec.ManualPolicy, "authority_grant_id": "synthetic-authority-" + gen, "authority_recording_position": 1}, "verification_policy": ec.Policy, "credential_spki_sha256": ec.Fingerprint(&issuer.PublicKey), "cnf": map[string]any{"jwk": hp.JWK(&holder.PublicKey)}, "status": map[string]any{"status_list": map[string]any{"idx": 0, "uri": statusURI}}}
	credential, e := sign(c, issuer, "dc+sd-jwt", "sample-issuer")
	if e != nil {
		return PrivateFixture{}, ErrSample
	}
	f := PrivateFixture{Version: 1, Profile: Profile, Generation: gen, Subject: subject, From: from, Until: until, Credential: credential + "~"}
	for k, dest := range map[*rsa.PrivateKey]*string{root: &f.RootKey, issuer: &f.IssuerKey, broker: &f.BrokerKey, holder: &f.HolderKey} {
		s, e := keyPEM(k)
		if e != nil {
			return PrivateFixture{}, ErrSample
		}
		*dest = s
	}
	return f, nil
}
func Parse(raw []byte, forbidden ...*rsa.PublicKey) (*Fixture, error) {
	if len(raw) == 0 || len(raw) > 65536 {
		return nil, ErrSample
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	var p PrivateFixture
	if d.Decode(&p) != nil || d.Decode(new(any)) != io.EOF || p.Version != 1 || p.Profile != Profile || !generationPattern.MatchString(p.Generation) || p.From.IsZero() || !p.Until.After(p.From) || p.Until.Sub(p.From) > 90*24*time.Hour {
		return nil, ErrSample
	}
	if id, e := uuid.Parse(p.Subject); e != nil || id.String() != p.Subject || id == uuid.Nil {
		return nil, ErrSample
	}
	root, e := parseKey(p.RootKey)
	if e != nil {
		return nil, e
	}
	issuer, e := parseKey(p.IssuerKey)
	if e != nil {
		return nil, e
	}
	broker, e := parseKey(p.BrokerKey)
	if e != nil {
		return nil, e
	}
	holder, e := parseKey(p.HolderKey)
	if e != nil {
		return nil, e
	}
	seen := map[string]bool{}
	for _, k := range []*rsa.PrivateKey{root, issuer, broker, holder} {
		fp := ec.Fingerprint(&k.PublicKey)
		if seen[fp] {
			return nil, ErrSample
		}
		seen[fp] = true
		for _, other := range forbidden {
			if other != nil && fp == ec.Fingerprint(other) {
				return nil, ErrSample
			}
		}
	}
	if !strings.HasSuffix(p.Credential, "~") {
		return nil, ErrSample
	}
	parts := strings.Split(strings.TrimSuffix(p.Credential, "~"), ".")
	if len(parts) != 3 {
		return nil, ErrSample
	}
	payload, e := base64.RawURLEncoding.DecodeString(parts[1])
	if e != nil {
		return nil, ErrSample
	}
	var c jwt.MapClaims
	if json.Unmarshal(payload, &c) != nil || c["synthetic"] != true || c["sub"] != p.Subject || c["exp"] != float64(p.Until.Unix()) || c["iat"] != float64(p.From.Unix()) || c["nbf"] != float64(p.From.Unix()) {
		return nil, ErrSample
	}
	employment, ok := c["employment"].(map[string]any)
	if !ok || len(employment) != 3 || employment["employer_id"] != sampleEmployer || employment["employer_name"] != "Synthetic Sample Organization" || employment["title"] != "Synthetic Sample Professional" || c["sample_notice"] != sampleNotice {
		return nil, ErrSample
	}
	evidence, ok := c["evidence_binding"].(map[string]any)
	if !ok || evidence["case_id"] != "synthetic-sample-"+p.Generation || evidence["employer_id"] != sampleEmployer || evidence["subject_id"] != p.Subject || evidence["snapshot_sha256"] != ec.Digest([]byte("sample:"+p.Generation)) || evidence["manifest_sha256"] != ec.Digest([]byte("sample-manifest:"+p.Generation)) || evidence["authority_grant_id"] != "synthetic-authority-"+p.Generation {
		return nil, ErrSample
	}
	cnf, ok := c["cnf"].(map[string]any)
	if !ok {
		return nil, ErrSample
	}
	pub, e := hp.ParseHolderJWK(cnf["jwk"])
	if e != nil || ec.Fingerprint(pub) != ec.Fingerprint(&holder.PublicKey) {
		return nil, ErrSample
	}
	from, until := p.From.Unix(), p.Until.Unix()
	age := int64(900)
	trust := pt.Input{Anchor: pt.Anchor{Issuer: rootIssuer, KID: "sample-root", Key: jwk(root, "sample-root"), Synthetic: true, ValidFrom: &from, ValidUntil: &until}, Policy: pt.Policy{Issuer: ec.Issuer, TrustURI: trustURI, AllowSynthetic: true, AuthorityMode: "CURRENT", MaxStatusAge: &age, MaxTrustAge: &age, MinTrustVersion: 1, MinStatusVersion: 1}}
	f := &Fixture{private: p, root: root, issuer: issuer, broker: broker, holder: holder, trust: trust}
	packet := trust
	packet.Credential = p.Credential
	packet.Policy.ExpectedSubject = p.Subject
	packet.Policy.Now = p.From.Unix()
	packet.Trust, packet.Status = f.materialAt(p.From)
	r, e := pt.Verify(packet, pt.NewState())
	if e != nil || !r.Credential.Eligible {
		return nil, ErrSample
	}
	return f, nil
}
func (f *Fixture) materialAt(now time.Time) (*pt.Artifact, *pt.Artifact) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := now.UTC().Unix()
	unavailable := func() (*pt.Artifact, *pt.Artifact) {
		return &pt.Artifact{Availability: "UNAVAILABLE"}, &pt.Artifact{Availability: "UNAVAILABLE"}
	}
	if now.Before(f.private.From) || !now.Before(f.private.Until) || n < f.lastIat {
		return unavailable()
	}
	if f.material != nil && n-f.lastIat < 60 {
		a, b := *f.material, *f.status
		return &a, &b
	}
	exp := n + 900
	if exp > f.private.Until.Unix() {
		exp = f.private.Until.Unix()
	}
	m := pt.Manifest{Issuer: rootIssuer, Subject: trustURI, Iat: n, Exp: exp, Version: n, Synthetic: true, Profile: pt.Profile, CredentialIssuer: ec.Issuer, VCT: ec.VCT, Keys: []pt.Key{{JWK: jwk(f.issuer, "sample-issuer"), From: f.private.From.Unix(), Until: f.private.Until.Unix()}}, Authority: []pt.Grant{{Employer: sampleEmployer, Claim: "employment.role", Policy: ec.Policy, From: f.private.From.Unix(), Until: f.private.Until.Unix(), Decision: "AUTHORIZED"}}, Status: pt.StatusKey{Issuer: rootIssuer, URI: statusURI, Purpose: "revocation", JWK: jwk(f.root, "sample-root")}}
	a, e := sign(m, f.root, "cvera-trust-material+jwt", "sample-root")
	if e != nil {
		return unavailable()
	}
	var buf bytes.Buffer
	z := zlib.NewWriter(&buf)
	if _, e = z.Write(make([]byte, 16384)); e != nil {
		return unavailable()
	}
	if e = z.Close(); e != nil {
		return unavailable()
	}
	st := pt.StatusToken{Issuer: rootIssuer, Subject: statusURI, Iat: n, Exp: exp, TTL: 900, Version: n, Synthetic: true, VCT: ec.VCT, CredentialIssuer: ec.Issuer, List: pt.List{Bits: 1, Lst: base64.RawURLEncoding.EncodeToString(buf.Bytes())}}
	b, e := sign(st, f.root, "statuslist+jwt", "sample-root")
	if e != nil {
		return unavailable()
	}
	f.lastIat = n
	f.material = &pt.Artifact{Availability: "AVAILABLE", JWS: a}
	f.status = &pt.Artifact{Availability: "AVAILABLE", JWS: b}
	aa, bb := *f.material, *f.status
	return &aa, &bb
}
func (f *Fixture) Material(context.Context) (*pt.Artifact, *pt.Artifact) {
	return f.materialAt(time.Now())
}
func (f *Fixture) Trust() pt.Input { return f.trust }
func (f *Fixture) Ready(now time.Time) bool {
	return !now.Before(f.private.From) && now.Before(f.private.Until)
}
func (f *Fixture) Summary() map[string]any {
	return map[string]any{"profile": Profile, "synthetic": true, "generation": f.private.Generation, "subject": f.private.Subject, "from": f.private.From, "until": f.private.Until, "credential_sha256": ec.Digest([]byte(f.private.Credential)), "root_spki_sha256": ec.Fingerprint(&f.root.PublicKey), "holder_spki_sha256": ec.Fingerprint(&f.holder.PublicKey)}
}
