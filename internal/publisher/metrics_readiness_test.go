/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package publisher

import (
	"context"
	"errors"
	"testing"
	"time"
)

// TestReadinessLeaderAware: the same long-pending state is ready on a standby
// and only counts against the leader from the moment it became leader.
func TestReadinessLeaderAware(t *testing.T) {
	e := newMetricsEnv(t)
	ctx := context.Background()
	threshold := 10 * time.Minute
	e.c.latestErr = errors.New("rpc down")
	_ = e.p.Enqueue(desired("api", 0x11, "uid-1"))
	drainQueue(ctx, e.p, 1)

	e.clock.Advance(2 * threshold)
	if err := e.ready(t, threshold); err != nil {
		t.Fatalf("standby not ready: %v", err)
	}
	e.expect(t, 0, mLeader)

	e.p.becomeLeader()
	e.expect(t, 1, mLeader)
	e.expect(t, 0, mOldest)
	if err := e.ready(t, threshold); err != nil {
		t.Fatalf("not ready right after becoming leader: %v", err)
	}

	e.clock.Advance(threshold)
	drainQueue(ctx, e.p, 1)
	if err := e.ready(t, threshold); err != nil {
		t.Fatalf("not ready at exactly the threshold: %v", err)
	}
	e.clock.Advance(time.Second)
	if err := e.ready(t, threshold); err == nil {
		t.Fatalf("leader still ready after pending past the threshold")
	}
	e.expect(t, 1, mLeader)
}

// TestReadinessStuckWorkloadDespiteProgress: other workloads confirming does
// not hide one that never settles.
func TestReadinessStuckWorkloadDespiteProgress(t *testing.T) {
	e := newMetricsEnv(t)
	ctx := context.Background()
	threshold := 10 * time.Minute
	e.p.becomeLeader()
	x := desired("stuck", 0x01, "uid-x")
	idX := mustID(t, x)
	e.fc.latestErrFor = func(id [32]byte) error {
		if id == idX {
			return errors.New("read fails for this workload only")
		}
		return nil
	}
	_ = e.p.Enqueue(x)

	for i := 0; i <= 12; i++ {
		e.clock.Set(metricsT0.Add(time.Duration(i) * time.Minute))
		_ = e.p.Enqueue(desired("y", byte(0x10+i), "uid-y"))
		_ = e.p.Enqueue(desired("z", byte(0x40+i), "uid-z"))
		drainQueue(ctx, e.p, 6)

		e.expect(t, 1, mPending) // only X
		e.expect(t, unixSeconds(e.clock.Now()), mLastConfirm)
		err := e.ready(t, threshold)
		elapsed := time.Duration(i) * time.Minute
		switch {
		case elapsed <= threshold && err != nil:
			t.Fatalf("minute %d: not ready: %v", i, err)
		case elapsed > threshold && err == nil:
			t.Fatalf("minute %d: ready although X has been pending %s", i, elapsed)
		}
	}
	e.expect(t, (12 * time.Minute).Seconds(), mOldest)
}

// TestReadinessRecovers: a prolonged Latest failure makes the leader not
// ready; once reads work and the queue drains, it is ready again and the
// whole stall is one confirmation-duration observation.
func TestReadinessRecovers(t *testing.T) {
	e := newMetricsEnv(t)
	ctx := context.Background()
	threshold := 5 * time.Minute
	e.p.becomeLeader()
	e.c.latestErr = errors.New("rpc down")
	_ = e.p.Enqueue(desired("api", 0x11, "uid-1"))
	drainQueue(ctx, e.p, 1)

	e.clock.Advance(6 * time.Minute)
	drainQueue(ctx, e.p, 1)
	if err := e.ready(t, threshold); err == nil {
		t.Fatalf("ready during a 6m Latest outage (threshold 5m)")
	}
	e.expect(t, 2, mErrors, "stage", stageLatest)

	e.c.latestErr = nil
	drainQueue(ctx, e.p, 5)
	if err := e.ready(t, threshold); err != nil {
		t.Fatalf("not ready after recovery: %v", err)
	}
	e.expect(t, 0, mPending)
	e.expectHist(t, 1, (6 * time.Minute).Seconds())
}

// TestStallThresholdZeroDisables: threshold 0 is always ready.
func TestStallThresholdZeroDisables(t *testing.T) {
	e := newMetricsEnv(t)
	e.p.becomeLeader()
	e.c.latestErr = errors.New("rpc down")
	_ = e.p.Enqueue(desired("api", 0x11, "uid-1"))
	drainQueue(context.Background(), e.p, 1)
	e.clock.Advance(48 * time.Hour)

	if err := e.ready(t, 0); err != nil {
		t.Fatalf("threshold 0 reported not ready: %v", err)
	}
	if err := e.ready(t, time.Minute); err == nil {
		t.Fatalf("the same state with a 1m threshold should be not ready")
	}
}

// TestNegativeThresholdRejected: a negative threshold is a configuration error.
func TestNegativeThresholdRejected(t *testing.T) {
	p, _, _ := newTestPublisher(t)
	check, err := p.NewReadyCheck(-time.Nanosecond)
	if err == nil || check != nil {
		t.Fatalf("NewReadyCheck(-1ns) = (%v, %v), want (nil, error)", check != nil, err)
	}
}

// TestReadinessThresholdBoundary: exactly the threshold is ready; one
// nanosecond more is not.
func TestReadinessThresholdBoundary(t *testing.T) {
	threshold := 15 * time.Minute
	if err := readinessError(true, threshold, threshold); err != nil {
		t.Fatalf("readinessError at the threshold: %v", err)
	}
	if err := readinessError(true, threshold+time.Nanosecond, threshold); err == nil {
		t.Fatalf("readinessError past the threshold: nil")
	}
	if err := readinessError(false, 100*threshold, threshold); err != nil {
		t.Fatalf("readinessError on a standby: %v", err)
	}
	if err := readinessError(true, 100*threshold, 0); err != nil {
		t.Fatalf("readinessError with threshold 0: %v", err)
	}

	e := newMetricsEnv(t)
	e.p.becomeLeader()
	e.c.latestErr = errors.New("rpc down")
	_ = e.p.Enqueue(desired("api", 0x11, "uid-1"))
	drainQueue(context.Background(), e.p, 1)

	e.clock.Set(metricsT0.Add(threshold))
	if err := e.ready(t, threshold); err != nil {
		t.Fatalf("age == threshold: %v", err)
	}
	e.clock.Set(metricsT0.Add(threshold + time.Nanosecond))
	if err := e.ready(t, threshold); err == nil {
		t.Fatalf("age == threshold+1ns: ready")
	}
}

// TestStandbyTimeNotCounted: a workload enqueued an hour before this instance
// became leader is measured from leadership.
func TestStandbyTimeNotCounted(t *testing.T) {
	e := newMetricsEnv(t)
	ctx := context.Background()
	threshold := 15 * time.Minute
	e.c.latestErr = errors.New("rpc down")
	_ = e.p.Enqueue(desired("api", 0x11, "uid-1"))

	leaderAt := metricsT0.Add(time.Hour)
	e.clock.Set(leaderAt)
	e.p.becomeLeader()
	drainQueue(ctx, e.p, 1)

	e.clock.Set(leaderAt.Add(threshold))
	if err := e.ready(t, threshold); err != nil {
		t.Fatalf("not ready at leaderSince+threshold: %v", err)
	}
	e.expect(t, threshold.Seconds(), mOldest)
	e.clock.Set(leaderAt.Add(threshold + time.Nanosecond))
	if err := e.ready(t, threshold); err == nil {
		t.Fatalf("ready after leaderSince+threshold")
	}
}

// TestConfirmedWithUnresolvedStaysPending: a matching read confirms while the
// sent transaction is unresolved. That is pending until the transaction's own
// outcome is seen; then it settles and is observed once.
func TestConfirmedWithUnresolvedStaysPending(t *testing.T) {
	e := newMetricsEnv(t)
	ctx := context.Background()
	e.p.becomeLeader()
	d := desired("api", 0x11, "uid-1")
	id := mustID(t, d)
	e.c.waitOut = WaitUnknown
	_ = e.p.Enqueue(d)
	drainQueue(ctx, e.p, 1)

	e.c.setRecord(e.p.revisionKey(d), e.s.sign(t, e.p, d))
	e.clock.Advance(time.Minute)
	drainQueue(ctx, e.p, 1)
	if confirmedKey(e.p, id) == nil {
		t.Fatalf("not confirmed by the matching read")
	}
	e.expect(t, 1, mPending)
	e.expect(t, 1, mUnresolved)
	e.expectHist(t, 0, 0)
	e.expect(t, 0, mWaits, "outcome", "mined")
	unknownBefore := e.value(t, mWaits, "outcome", "unknown")
	if unknownBefore < 2 {
		t.Fatalf("waits{unknown} = %v, want the send-path wait and the recheck counted (>= 2)", unknownBefore)
	}

	e.c.waitOut = WaitMinedSuccess
	e.clock.Advance(time.Minute)
	drainQueue(ctx, e.p, 5)
	e.expect(t, 0, mPending)
	e.expect(t, 0, mUnresolved)
	e.expectHist(t, 1, (2 * time.Minute).Seconds())
	// The handle resolved through a recheck, which is counted like any Wait.
	e.expect(t, 1, mWaits, "outcome", "mined")
}
