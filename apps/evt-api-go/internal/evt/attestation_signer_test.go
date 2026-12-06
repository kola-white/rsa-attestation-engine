package evt

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

func TestSignerCustodyInputValidation(t *testing.T) {
	strong, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	weak, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	encode := func(k *rsa.PrivateKey) []byte {
		der, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	}
	valid := encode(strong)
	for _, tc := range []struct {
		name  string
		data  []byte
		allow bool
	}{
		{"valid", valid, true},
		{"weak", encode(weak), false},
		{"multiple", append(append([]byte{}, valid...), valid...), false},
		{"trailing", append(append([]byte{}, valid...), []byte("unexpected")...), false},
		{"leading", append([]byte("unexpected\n"), valid...), false},
		{"malformed", []byte("not a private key"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "local-test.pem")
			if err := os.WriteFile(path, tc.data, 0600); err != nil {
				t.Fatal(err)
			}
			s, err := NewAttestationSignerFromPEMPath(path)
			if (err == nil) != tc.allow {
				t.Fatalf("allow=%v err=%v", tc.allow, err)
			}
			if tc.allow && (s.KeyID() != "local-test" || s.PublicKey().N.Cmp(strong.N) != 0) {
				t.Fatal("key binding changed")
			}
		})
	}
}
