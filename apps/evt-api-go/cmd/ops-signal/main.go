// ops-signal reads the existing native recovery-health record and emits only
// bounded CloudWatch metadata by default. Explicit --publish uses an installed
// least-privilege SDK profile after validating the exact machine identity.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	op "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/opsmonitor"
)

func run(args []string, out, diagnostic io.Writer, now time.Time) int {
	return runWithPublisher(args, out, diagnostic, now, op.Publish)
}

func runWithPublisher(args []string, out, diagnostic io.Writer, now time.Time, publish func(context.Context, string, string, op.Packet) error) int {
	f := flag.NewFlagSet("ops-signal", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	path := f.String("recovery-health", "", "existing absolute protected native health path")
	host := f.Bool("host-reserves", false, "observe existing Linux host memory and disk floors")
	send := f.Bool("publish", false, "explicitly publish through the installed source-specific SDK profile")
	profile := f.String("profile", "", "approved source-specific profile; never a credential")
	writer := f.String("expected-writer-arn", "", "exact installed least-privilege writer identity")
	if f.Parse(args) != nil || f.NArg() != 0 || (!*host && !filepath.IsAbs(*path)) || (*host && *path != "") || (*send && (*profile == "" || *writer == "")) || (!*send && (*profile != "" || *writer != "")) {
		fmt.Fprintln(diagnostic, "OPS_SIGNAL_ARGUMENTS_INVALID")
		return 64
	}
	var delivery func(op.Packet) error
	if *send {
		delivery = func(p op.Packet) error { return publish(context.Background(), *profile, *writer, p) }
	}
	if *host {
		memory := op.Observation{State: op.Unavailable, Reason: "MEMORY_UNAVAILABLE"}
		if mem, e := os.Open("/proc/meminfo"); e == nil {
			memory = op.MemoryReserve(mem)
			mem.Close()
		}
		disk := op.Observation{State: op.Unavailable, Reason: "DISK_UNAVAILABLE"}
		var st syscall.Statfs_t
		if syscall.Statfs("/", &st) == nil && st.Bsize > 0 {
			disk = op.DiskReserve(uint64(st.Bavail) * uint64(st.Bsize))
		}
		return emit(out, diagnostic, now, "NorStar/CveraHost", map[string]op.Observation{"MemoryReserve": memory, "DiskReserve": disk}, delivery)
	}
	obs := op.Observation{State: op.Unavailable, Reason: "SOURCE_UNAVAILABLE"}
	st, err := os.Lstat(*path)
	if err == nil && st.Mode().IsRegular() && st.Size() <= 4096 && st.Mode().Perm()&0077 == 0 {
		file, err := os.Open(*path)
		if err == nil {
			// Recheck the opened inode; do not consume a replaced source file.
			opened, e := file.Stat()
			if e == nil && os.SameFile(st, opened) {
				_, markerErr := os.Lstat(filepath.Join(filepath.Dir(*path), "BACKUP_REVIEW_REQUIRED"))
				reviewRequired := markerErr == nil || !os.IsNotExist(markerErr)
				obs = op.Recovery(file, now, reviewRequired)
			}
			file.Close()
		}
	}
	return emit(out, diagnostic, now, "NorStar/CveraRecovery", map[string]op.Observation{"Recovery": obs}, delivery)
}

func emit(out, diagnostic io.Writer, now time.Time, namespace string, observations map[string]op.Observation, delivery func(op.Packet) error) int {
	data := []op.Datum{}
	for signal, obs := range observations {
		data = append(data, op.Datum{MetricName: "SignalState", Dimensions: []op.Dimension{{Name: "Signal", Value: signal}}, Timestamp: now.UTC().Format(time.RFC3339Nano), Value: int(obs.State), Unit: "None", StorageResolution: 60})
		fmt.Fprintln(diagnostic, obs.Reason)
	}
	packet := op.Packet{Namespace: namespace, MetricData: data}
	if delivery != nil {
		if delivery(packet) != nil {
			fmt.Fprintln(diagnostic, "OPS_METRIC_DELIVERY_UNCONFIRMED")
			return 75
		}
		fmt.Fprintln(out, packet.AcceptedSummary())
		return 0
	}
	if json.NewEncoder(out).Encode(packet) != nil {
		return 74
	}
	// Valid unavailable/unhealthy packets must reach the transport; a nonzero
	// exit here would silently suppress precisely the failures being monitored.
	return 0
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, time.Now())) }
