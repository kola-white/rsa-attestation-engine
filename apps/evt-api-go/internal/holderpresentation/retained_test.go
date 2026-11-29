package holderpresentation

import "testing"

func TestRetainedReplay(t *testing.T) {
	s := NewStore()
	if !s.Consume("verifier/challenge") {
		t.Fatal("first")
	}
	r, e := RestoreStore(s.Consumed())
	if e != nil {
		t.Fatal(e)
	}
	if r.Consume("verifier/challenge") {
		t.Fatal("replay after restore")
	}
	for _, keys := range [][]string{nil, {""}, {"duplicate", "duplicate"}} {
		if _, e := RestoreStore(keys); e == nil {
			t.Fatal("invalid replay snapshot accepted")
		}
	}
}
