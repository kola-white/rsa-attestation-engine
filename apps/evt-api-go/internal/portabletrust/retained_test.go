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

func TestMergeRecoveryCheckpointsPreservesEveryFloor(t *testing.T) {
	a, b := NewState(), NewState()
	a.retain("trusted/trust", "v2", 2, 100, 0)
	a.retain("other/status", "s4", 4, 110, 0)
	b.retain("trusted/trust", "v3", 3, 120, 0)
	b.retain("other/status", "s3", 3, 90, 0)
	x, _ := a.Snapshot()
	y, _ := b.Snapshot()
	m, e := MergeRetained(x, y)
	if e != nil || m.cached("trusted/trust") != "v3" || m.cached("other/status") != "s4" {
		t.Fatal("lost recovery floor", e)
	}
	for _, bad := range []string{"equivocation", "crossed"} {
		c := NewState()
		if bad == "equivocation" {
			c.retain("trusted/trust", "different-v2", 2, 100, 0)
		} else {
			c.retain("trusted/trust", "v1", 1, 130, 0)
		}
		z, _ := c.Snapshot()
		if _, e = MergeRetained(x, z); e == nil {
			t.Fatal("accepted", bad)
		}
	}
	if a.cached("trusted/trust") != "v2" {
		t.Fatal("merge mutated input")
	}
}
