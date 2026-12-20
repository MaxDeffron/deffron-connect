package desktop

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestShutdownWaitsOnlyOnceAndIsBounded(t *testing.T) {
	var calls atomic.Int32
	release := make(chan struct{})
	defer close(release)
	started := make(chan struct{})
	shutdown := BoundedShutdown(20*time.Millisecond, func(ctx context.Context) {
		if _, ok := ctx.Deadline(); !ok {
			t.Error("missing shutdown deadline")
		}
		calls.Add(1)
		close(started)
		<-release
	})
	done := make(chan struct{})
	go func() { shutdown(); shutdown(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("shutdown exceeded budget")
	}
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("cleanup never started")
	}
	if calls.Load() != 1 {
		t.Fatal("cleanup ran more than once")
	}
}
