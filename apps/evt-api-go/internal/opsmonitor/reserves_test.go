package opsmonitor

import (
	"strings"
	"testing"
)

func TestPreservedReserveFloorsAndMissingData(t *testing.T) {
	for _, c := range []struct {
		raw  string
		want State
	}{{"MemAvailable: 262144 kB\n", Healthy}, {"MemAvailable: 262143 kB\n", Unhealthy}, {"MemTotal: 1048576 kB\n", Unavailable}, {"MemAvailable: -1 kB\n", Unavailable}, {"MemAvailable: 999999 B\n", Unavailable}, {"MemAvailable: nope kB\n", Unavailable}} {
		if got := MemoryReserve(strings.NewReader(c.raw)); got.State != c.want {
			t.Fatalf("%q: %+v", c.raw, got)
		}
	}
	if got := MemoryReserve(nil); got.State != Unavailable {
		t.Fatal(got)
	}
	if got := DiskReserve(3 * 1024 * 1024 * 1024); got.State != Healthy {
		t.Fatal(got)
	}
	if got := DiskReserve(3*1024*1024*1024 - 1); got.State != Unhealthy {
		t.Fatal(got)
	}
}
