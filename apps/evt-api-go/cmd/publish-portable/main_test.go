package main

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestWatchDoesNotOverlapAndRetriesThroughTheSameJob(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ticks := make(chan time.Time, 1)
	started := make(chan struct{}, 3)
	release := make(chan struct{}, 3)
	done := make(chan struct{})
	var active, calls, reports atomic.Int32
	reported := make(chan struct{}, 3)
	go func() {
		watch(ctx, ticks, time.Second, func(job context.Context) (int64, error) {
			if active.Add(1) != 1 {
				t.Error("overlapping publisher")
			}
			defer active.Add(-1)
			n := calls.Add(1)
			started <- struct{}{}
			select {
			case <-release:
			case <-job.Done():
				return 0, job.Err()
			}
			if n == 1 {
				return 0, errors.New("uncertain first attempt")
			}
			return int64(n), nil
		}, func(v int64, e error) {
			n := reports.Add(1)
			if (n == 1) != (e != nil) {
				t.Error("wrong publication confirmation")
			}
			reported <- struct{}{}
		})
		close(done)
	}()
	<-started
	ticks <- time.Now()
	if calls.Load() != 1 {
		t.Fatal("overlapping retry")
	}
	release <- struct{}{}
	<-started
	if calls.Load() != 2 {
		t.Fatal("missing scheduled retry")
	}
	release <- struct{}{}
	<-reported
	<-reported
	cancel()
	<-done
	if reports.Load() != 2 {
		t.Fatal("missing outcomes")
	}
}
func TestWatchDeadlineIsBoundedAndCancellationStopsScheduling(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ticks := make(chan time.Time)
	var calls int
	watch(ctx, ticks, 10*time.Millisecond, func(job context.Context) (int64, error) { calls++; <-job.Done(); return 0, job.Err() }, func(_ int64, e error) {
		if !errors.Is(e, context.DeadlineExceeded) {
			t.Error("deadline not enforced")
		}
		cancel()
	})
	if calls != 1 {
		t.Fatal("publication continued after cancellation")
	}
}
