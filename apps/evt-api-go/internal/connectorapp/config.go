// Package connectorapp wires MCP-03 into the existing application. It never
// initializes state, creates accounts, issues credentials or activates gates.
package connectorapp

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	ca "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorauth"
	cu "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorusage"
	ec "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/evidencecredential"
	pt "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/portabletrust"
	"golang.org/x/sys/unix"
)

var ErrConfig = errors.New("MCP03_PROTECTED_CONFIGURATION_UNAVAILABLE")

type FileConfig struct {
	Version           int                   `json:"version"`
	Origin            string                `json:"origin"`
	LoginURL          string                `json:"loginURL"`
	AllowedOrigins    []string              `json:"allowedOrigins"`
	Epoch             string                `json:"epoch"`
	FenceFile         string                `json:"fenceFile"`
	Generation        string                `json:"generation"`
	StateKey          string                `json:"stateKey"`
	OAuthSecret       string                `json:"oauthSecret"`
	ReferenceKey      string                `json:"referenceKey"`
	RequestKeyFile    string                `json:"requestKeyFile"`
	RequestKID        string                `json:"requestKID"`
	RequestFrom       time.Time             `json:"requestFrom"`
	RequestUntil      time.Time             `json:"requestUntil"`
	Trust             pt.Input              `json:"trust"`
	StatusURL         string                `json:"statusURL"`
	UsageCohorts      map[string]cu.Cohort  `json:"usageCohorts,omitempty"`
	RegisteredClients []ca.RegisteredClient `json:"registeredClients,omitempty"`
	ReviewerSample    *ReviewerSampleConfig `json:"reviewerSample,omitempty"`
}
type loaded struct {
	file                                FileConfig
	stateKey, oauthSecret, referenceKey []byte
	signer                              *rsa.PrivateKey
}

func privateRead(path string, max int64) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, ErrConfig
	}
	d, e := os.Lstat(filepath.Dir(path))
	if e != nil || !d.IsDir() || d.Mode().Perm()&0077 != 0 {
		return nil, ErrConfig
	}
	fd, e := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if e != nil {
		return nil, ErrConfig
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || (os.Geteuid() != 0 && st.Uid != uint32(os.Geteuid())) || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0077 != 0 || st.Size > max {
		return nil, ErrConfig
	}
	b, e := io.ReadAll(io.LimitReader(f, max+1))
	if e != nil || int64(len(b)) > max {
		return nil, ErrConfig
	}
	return b, nil
}
func origin(s string) bool {
	u, e := url.Parse(s)
	return e == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && u.Path == "" && u.RawQuery == "" && u.Fragment == ""
}
func publicURI(s string) bool {
	u, e := url.Parse(s)
	return e == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && u.RawQuery == "" && u.Fragment == ""
}
func load(path string) (loaded, error) {
	var out loaded
	b, e := privateRead(path, 32768)
	if e != nil {
		return out, e
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&out.file) != nil || d.Decode(new(any)) != io.EOF {
		return loaded{}, ErrConfig
	}
	c := out.file
	if ca.ValidateRegisteredClients(c.RegisteredClients) != nil {
		return loaded{}, ErrConfig
	}
	for _, client := range c.RegisteredClients {
		if client.ID == c.StateKey || client.ID == c.OAuthSecret || client.ID == c.ReferenceKey {
			return loaded{}, ErrConfig
		}
	}
	if c.Version != 1 || !origin(c.Origin) || !publicURI(c.LoginURL) || !publicURI(c.StatusURL) || !publicURI(c.Trust.Policy.TrustURI) || c.StatusURL == c.Trust.Policy.TrustURI || len(c.AllowedOrigins) > 8 || len(c.Generation) < 16 || len(c.Generation) > 128 || len(c.Epoch) < 16 || len(c.Epoch) > 128 || !strings.HasPrefix(c.RequestKID, "mcp03-request-") || len(c.RequestKID) > 128 {
		return loaded{}, ErrConfig
	}
	for _, o := range c.AllowedOrigins {
		if !origin(o) {
			return loaded{}, ErrConfig
		}
	}
	if !filepath.IsAbs(c.FenceFile) {
		return loaded{}, ErrConfig
	}
	if c.Trust.Anchor.Synthetic || c.Trust.Policy.AllowSynthetic || c.Trust.Anchor.ValidFrom == nil || c.Trust.Anchor.ValidUntil == nil || c.Trust.Policy.Issuer != ec.Issuer || c.Trust.Policy.MinTrustVersion < 1 || c.Trust.Policy.MinStatusVersion < 1 || c.Trust.Policy.Now != 0 || c.Trust.Policy.ExpectedSubject != "" || c.Trust.Credential != "" || c.Trust.Trust != nil || c.Trust.Status != nil {
		return loaded{}, ErrConfig
	}
	if c.Trust.Policy.AuthorityMode != "CURRENT" && c.Trust.Policy.AuthorityMode != "ISSUANCE_TIME" {
		return loaded{}, ErrConfig
	}
	for _, v := range []*int64{c.Trust.Policy.MaxStatusAge, c.Trust.Policy.MaxTrustAge} {
		if v != nil && (*v < 1 || *v > 900) {
			return loaded{}, ErrConfig
		}
	}
	root, e := pt.KeyRSA(c.Trust.Anchor.Key)
	if e != nil || c.Trust.Anchor.KID != c.Trust.Anchor.Key.KID {
		return loaded{}, ErrConfig
	}
	for encoded, target := range map[string]*[]byte{c.StateKey: &out.stateKey, c.OAuthSecret: &out.oauthSecret, c.ReferenceKey: &out.referenceKey} {
		v, e := base64.RawURLEncoding.DecodeString(encoded)
		if e != nil || len(v) != 32 {
			return loaded{}, ErrConfig
		}
		*target = v
	}
	if len(out.stateKey) != 32 || len(out.oauthSecret) != 32 || len(out.referenceKey) != 32 || bytes.Equal(out.stateKey, out.oauthSecret) || bytes.Equal(out.stateKey, out.referenceKey) || bytes.Equal(out.oauthSecret, out.referenceKey) {
		return loaded{}, ErrConfig
	}
	b, e = privateRead(c.RequestKeyFile, 16384)
	if e != nil {
		return loaded{}, ErrConfig
	}
	block, rest := pem.Decode(b)
	if block == nil || block.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return loaded{}, ErrConfig
	}
	key, e := x509.ParsePKCS8PrivateKey(block.Bytes)
	if e != nil {
		return loaded{}, ErrConfig
	}
	k, ok := key.(*rsa.PrivateKey)
	if !ok || k.Validate() != nil || k.N.BitLen() < 3072 || k.E != 65537 || k.N.Cmp(root.N) == 0 || !c.RequestUntil.After(c.RequestFrom) {
		return loaded{}, ErrConfig
	}
	out.signer = k
	if validateSampleConfig(c, out) != nil {
		return loaded{}, ErrConfig
	}
	return out, nil
}

// ControlConfig is available only to the explicit local owner CLI. It uses the
// same protected-file validation as the application and is never an HTTP DTO.
func ControlConfig(path string) (FileConfig, []byte, error) {
	c, e := load(path)
	if e != nil {
		return FileConfig{}, nil, e
	}
	if c.file.ReviewerSample != nil && c.file.ReviewerSample.Enabled {
		if _, _, _, e = loadSample(c); e != nil {
			return FileConfig{}, nil, ErrConfig
		}
	}
	return c.file, append([]byte(nil), c.stateKey...), nil
}

// EpochAllowed is a protected fence outside the database. A recovery operation
// changes it before restoring/reconciling database state, so old processes and
// old restored readiness rows cannot silently resume connector access.
func EpochAllowed(c FileConfig) bool {
	b, e := privateRead(c.FenceFile, 256)
	return e == nil && strings.TrimSpace(string(b)) == c.Epoch
}
