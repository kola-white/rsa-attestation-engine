package portabletrust

import "testing"

func TestRetainedHighWater(t *testing.T) {
	s := NewState()
	if !s.retain("trusted/trust", "signed-new", 2, 100, 0) {
		t.Fatal("retain")
	}
	raw, e := s.Snapshot()
	if e != nil {
		t.Fatal(e)
	}
	r, e := RestoreState(raw)
	if e != nil {
		t.Fatal(e)
	}
	if r.retain("trusted/trust", "signed-old", 1, 99, 0) || r.retain("trusted/trust", "equivocation", 2, 100, 0) {
		t.Fatal("rollback/equivocation accepted after restore")
	}
	if r.cached("trusted/trust") != "signed-new" {
		t.Fatal("cache changed")
	}
	for _, bad := range []string{`null`, `{} true`, `{"a":{"Version":0,"Iat":100,"Raw":"x"}}`, `{"a":{"Version":1,"Iat":100,"Raw":"x","private":"no"}}`} {
		if _, e := RestoreState([]byte(bad)); e == nil {
			t.Fatal("malformed snapshot accepted")
		}
	}
}
