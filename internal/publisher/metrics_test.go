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
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// --- test scaffolding for the observability tests ---------------------------

// fakeClock is the publisher's clock in these tests. Nothing sleeps: time moves
// only when a test moves it.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

var metricsT0 = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func (c *fakeClock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = t
}

// faultChain adds the faults fakeChain cannot express: a Prepare or Wait
// error, and a Latest error for one workload only.
type faultChain struct {
	*fakeChain

	fmu          sync.Mutex
	prepareErr   error
	waitErr      error
	latestErrFor func(id [32]byte) error
}

func (f *faultChain) Latest(ctx context.Context, id [32]byte) (OnChain, error) {
	f.fmu.Lock()
	errFor := f.latestErrFor
	f.fmu.Unlock()
	if errFor != nil {
		if err := errFor(id); err != nil {
			return OnChain{}, err
		}
	}
	return f.fakeChain.Latest(ctx, id)
}

func (f *faultChain) Prepare(ctx context.Context, id [32]byte, key RevisionKey, sig []byte) (PreparedTx, error) {
	f.fmu.Lock()
	err := f.prepareErr
	f.fmu.Unlock()
	if err != nil {
		return nil, err
	}
	return f.fakeChain.Prepare(ctx, id, key, sig)
}

func (f *faultChain) Wait(ctx context.Context, p PreparedTx) (WaitOutcome, error) {
	f.fmu.Lock()
	err := f.waitErr
	f.fmu.Unlock()
	if err != nil {
		return WaitUnknown, err
	}
	return f.fakeChain.Wait(ctx, p)
}

type metricsEnv struct {
	p      *PublisherV2
	c      *fakeChain
	fc     *faultChain
	s      *fakeSigner
	script *inFlightScript
	clock  *fakeClock
	reg    *prometheus.Registry
}

// newMetricsEnv is a zero-delay publisher on a fake clock, with its metrics
// registered in a fresh registry.
func newMetricsEnv(t *testing.T) *metricsEnv {
	t.Helper()
	p, c, s, script := zeroDelayPublisher(t)
	clock := &fakeClock{t: metricsT0}
	p.now = clock.Now
	fc := &faultChain{fakeChain: c}
	p.chain = fc
	reg := prometheus.NewRegistry()
	if err := p.RegisterMetrics(reg); err != nil {
		t.Fatalf("RegisterMetrics: %v", err)
	}
	return &metricsEnv{p: p, c: c, fc: fc, s: s, script: script, clock: clock, reg: reg}
}

// value returns the counter or gauge value of the series name{labels}, where
// labels are key, value pairs. A missing series fails the test.
func (e *metricsEnv) value(t *testing.T, name string, labels ...string) float64 {
	t.Helper()
	mfs, err := e.reg.Gather()
	if err != nil {
		t.Fatalf("gather: %v", err)
	}
	for _, mf := range mfs {
		if mf.GetName() != name {
			continue
		}
	metrics:
		for _, m := range mf.GetMetric() {
			for i := 0; i+1 < len(labels); i += 2 {
				found := false
				for _, lp := range m.GetLabel() {
					if lp.GetName() == labels[i] && lp.GetValue() == labels[i+1] {
						found = true
					}
				}
				if !found {
					continue metrics
				}
			}
			switch {
			case m.GetCounter() != nil:
				return m.GetCounter().GetValue()
			case m.GetGauge() != nil:
				return m.GetGauge().GetValue()
			}
			t.Fatalf("%s%v is neither a counter nor a gauge", name, labels)
		}
	}
	t.Fatalf("series %s%v not found", name, labels)
	return 0
}

// hist returns the confirmation histogram's sample count and sum.
func (e *metricsEnv) hist(t *testing.T) (uint64, float64) {
	t.Helper()
	mfs, err := e.reg.Gather()
	if err != nil {
		t.Fatalf("gather: %v", err)
	}
	for _, mf := range mfs {
		if mf.GetName() == "pod_publisher_confirmation_duration_seconds" {
			h := mf.GetMetric()[0].GetHistogram()
			return h.GetSampleCount(), h.GetSampleSum()
		}
	}
	t.Fatalf("confirmation histogram not found")
	return 0, 0
}

func (e *metricsEnv) ready(t *testing.T, threshold time.Duration) error {
	t.Helper()
	check, err := e.p.NewReadyCheck(threshold)
	if err != nil {
		t.Fatalf("NewReadyCheck(%s): %v", threshold, err)
	}
	return check(nil)
}

func (e *metricsEnv) expect(t *testing.T, want float64, name string, labels ...string) {
	t.Helper()
	if got := e.value(t, name, labels...); got != want {
		t.Errorf("%s%v = %v, want %v", name, labels, got, want)
	}
}

func (e *metricsEnv) expectHist(t *testing.T, count uint64, sum float64) {
	t.Helper()
	if c, s := e.hist(t); c != count || s != sum {
		t.Errorf("confirmation_duration_seconds count=%d sum=%v, want count=%d sum=%v", c, s, count, sum)
	}
}

const (
	mPrepares    = "pod_publisher_prepares_total"
	mSends       = "pod_publisher_sends_total"
	mWaits       = "pod_publisher_wait_outcomes_total"
	mErrors      = "pod_publisher_operation_errors_total"
	mPending     = "pod_publisher_pending_workloads"
	mUnresolved  = "pod_publisher_unresolved_transactions"
	mOldest      = "pod_publisher_oldest_pending_seconds"
	mLeader      = "pod_publisher_is_leader"
	mBlocked     = "pod_publisher_blocked"
	mLastPublish = "pod_publisher_last_publish_timestamp_seconds"
	mLastConfirm = "pod_publisher_last_confirmation_timestamp_seconds"
)

var allStages = []string{stageSign, stageLatest, stageInFlight, stagePrepare, stageSend, stageWait}

// --- metrics ----------------------------------------------------------------

// TestMetricsPublishPath: one clean publish is one prepare, one first send,
// one mined wait and one confirmation-duration observation, and leaves
// nothing pending.
func TestMetricsPublishPath(t *testing.T) {
	e := newMetricsEnv(t)
	ctx := context.Background()
	e.p.becomeLeader()
	_ = e.p.Enqueue(desired("api", 0x11, "uid-1"))
	e.expect(t, 1, mPending)

	e.clock.Advance(10 * time.Second)
	drainQueue(ctx, e.p, 5)

	e.expect(t, 1, mPrepares)
	e.expect(t, 1, mSends, "kind", "first", "outcome", "accepted")
	e.expect(t, 0, mSends, "kind", "resend", "outcome", "accepted")
	e.expect(t, 1, mWaits, "outcome", "mined")
	e.expectHist(t, 1, 10)
	e.expect(t, 0, mPending)
	e.expect(t, 0, mUnresolved)
	e.expect(t, 0, mOldest)
	now := unixSeconds(e.clock.Now())
	e.expect(t, now, mLastPublish)
	e.expect(t, now, mLastConfirm)
	for _, s := range allStages {
		e.expect(t, 0, mErrors, "stage", s)
	}
}

// TestMetricsResendIsNotAPrepare: an unknown outcome keeps the attempt, so the
// retry is a resend of the same transaction, not a second prepare.
func TestMetricsResendIsNotAPrepare(t *testing.T) {
	e := newMetricsEnv(t)
	ctx := context.Background()
	e.p.becomeLeader()
	e.c.waitOut = WaitUnknown
	_ = e.p.Enqueue(desired("api", 0x11, "uid-1"))

	drainQueue(ctx, e.p, 1)
	e.expect(t, 1, mPrepares)
	e.expect(t, 1, mSends, "kind", "first", "outcome", "accepted")
	e.expect(t, 1, mWaits, "outcome", "unknown")
	e.expect(t, 1, mUnresolved)
	e.expect(t, 1, mPending)

	e.c.waitOut = WaitMinedSuccess
	drainQueue(ctx, e.p, 5)
	e.expect(t, 1, mPrepares)
	e.expect(t, 1, mSends, "kind", "first", "outcome", "accepted")
	e.expect(t, 1, mSends, "kind", "resend", "outcome", "accepted")
	e.expect(t, 1, mWaits, "outcome", "mined")
	e.expect(t, 0, mUnresolved)
	e.expect(t, 0, mPending)
	if e.c.prepares != 1 {
		t.Fatalf("chain saw %d prepares, want 1", e.c.prepares)
	}
}

// TestMetricsErrorStages: one fault per stage increments that stage only.
func TestMetricsErrorStages(t *testing.T) {
	boom := errors.New("injected fault")
	cases := []struct {
		stage string
		fault func(e *metricsEnv)
	}{
		{stageSign, func(e *metricsEnv) { e.s.err = boom }},
		{stageLatest, func(e *metricsEnv) { e.c.latestErr = boom }},
		{stageInFlight, func(e *metricsEnv) { e.script.set(0, 0, boom) }},
		{stagePrepare, func(e *metricsEnv) { e.fc.prepareErr = boom }},
		{stageSend, func(e *metricsEnv) { e.c.sendErr = boom }},
		{stageWait, func(e *metricsEnv) { e.fc.waitErr = boom }},
	}
	for _, tc := range cases {
		t.Run(tc.stage, func(t *testing.T) {
			e := newMetricsEnv(t)
			e.p.becomeLeader()
			tc.fault(e)
			_ = e.p.Enqueue(desired("api", 0x11, "uid-1"))
			if n := drainQueue(context.Background(), e.p, 1); n != 1 {
				t.Fatalf("ran %d passes, want 1", n)
			}
			for _, s := range allStages {
				want := 0.0
				if s == tc.stage {
					want = 1
				}
				e.expect(t, want, mErrors, "stage", s)
			}
			e.expect(t, 1, mPending)
			switch tc.stage {
			case stageSend:
				e.expect(t, 1, mSends, "kind", "first", "outcome", "error")
			case stageWait:
				e.expect(t, 1, mWaits, "outcome", "error")
			case stageInFlight:
				e.expect(t, 1, mBlocked)
			}
		})
	}
}

// TestReconciliationConfirmCountsAsProgress: a record already on chain is
// confirmed by the read, with no send. That is progress: last confirmation is
// set, last publish is not, and the workload is settled.
func TestReconciliationConfirmCountsAsProgress(t *testing.T) {
	e := newMetricsEnv(t)
	e.p.becomeLeader()
	d := desired("api", 0x11, "uid-1")
	e.c.setRecord(e.p.revisionKey(d), e.s.sign(t, e.p, d))
	_ = e.p.Enqueue(d)
	e.clock.Advance(3 * time.Second)
	drainQueue(context.Background(), e.p, 5)

	if e.c.sends != 0 || e.c.prepares != 0 {
		t.Fatalf("sends=%d prepares=%d, want none", e.c.sends, e.c.prepares)
	}
	if confirmedKey(e.p, mustID(t, d)) == nil {
		t.Fatalf("not confirmed")
	}
	e.expect(t, unixSeconds(e.clock.Now()), mLastConfirm)
	e.expect(t, 0, mLastPublish)
	e.expect(t, 0, mPending)
	e.expect(t, 0, mPrepares)
	e.expectHist(t, 1, 3)
	if err := e.ready(t, time.Second); err != nil {
		t.Fatalf("ready: %v", err)
	}
}

// TestPendingSinceSurvivesSupersede: a newer revision does not restart the
// clock. The workload has been unsettled since the first one.
func TestPendingSinceSurvivesSupersede(t *testing.T) {
	e := newMetricsEnv(t)
	ctx := context.Background()
	e.p.becomeLeader()
	e.c.latestErr = errors.New("rpc down")

	_ = e.p.Enqueue(desired("api", 0x11, "uid-1"))
	drainQueue(ctx, e.p, 1)
	e.clock.Advance(5 * time.Minute)
	_ = e.p.Enqueue(desired("api", 0x22, "uid-1"))
	drainQueue(ctx, e.p, 1)
	e.clock.Advance(5 * time.Minute)

	e.expect(t, 1, mPending)
	e.expect(t, (10 * time.Minute).Seconds(), mOldest)
	if err := e.ready(t, 10*time.Minute); err != nil {
		t.Fatalf("ready at exactly the threshold: %v", err)
	}
	if err := e.ready(t, 9*time.Minute); err == nil {
		t.Fatalf("ready although pending since t0 for 10m (threshold 9m)")
	}
}

// TestIdleToPendingStartsTimer: idle time while settled does not count. A new
// revision starts the clock when it arrives.
func TestIdleToPendingStartsTimer(t *testing.T) {
	e := newMetricsEnv(t)
	ctx := context.Background()
	threshold := 15 * time.Minute
	e.p.becomeLeader()
	_ = e.p.Enqueue(desired("api", 0x11, "uid-1"))
	drainQueue(ctx, e.p, 5)
	e.expect(t, 0, mPending)

	e.clock.Advance(2 * time.Hour)
	t1 := e.clock.Now()
	e.c.latestErr = errors.New("rpc down")
	_ = e.p.Enqueue(desired("api", 0x22, "uid-1"))
	e.expect(t, 1, mPending)
	e.expect(t, 0, mOldest)
	drainQueue(ctx, e.p, 1)
	if err := e.ready(t, threshold); err != nil {
		t.Fatalf("ready at t1: %v", err)
	}

	e.clock.Set(t1.Add(threshold))
	drainQueue(ctx, e.p, 1)
	e.expect(t, threshold.Seconds(), mOldest)
	if err := e.ready(t, threshold); err != nil {
		t.Fatalf("ready at t1+threshold: %v", err)
	}
	e.clock.Advance(time.Second)
	if err := e.ready(t, threshold); err == nil {
		t.Fatalf("still ready after t1+threshold")
	}
}

// TestDroppedConfirmationRestartsTimer: B is confirmed by a read while A's
// transaction is unresolved (pending). A's revert settles B; in the same pass
// a read no longer shows B and drops the confirmation, so B is pending again,
// counted from that read rather than from when A was first desired or from a
// later state change.
func TestDroppedConfirmationRestartsTimer(t *testing.T) {
	e := newMetricsEnv(t)
	ctx := context.Background()
	e.p.becomeLeader()
	revA := desired("api", 0x11, "uid-1")
	revB := desired("api", 0x22, "uid-1")
	id := mustID(t, revA)
	outcomeA, outcomeB := WaitUnknown, WaitUnknown
	e.c.waitFor = func(tx PreparedTx) WaitOutcome {
		if strings.Contains(tx.Hash(), "cfg11") {
			return outcomeA
		}
		return outcomeB
	}

	_ = e.p.Enqueue(revA)
	drainQueue(ctx, e.p, 1)
	e.expect(t, 1, mUnresolved)

	e.clock.Advance(time.Minute)
	_ = e.p.Enqueue(revB)
	e.c.setRecord(e.p.revisionKey(revB), e.s.sign(t, e.p, revB))
	drainQueue(ctx, e.p, 1)
	if k := confirmedKey(e.p, id); k == nil || *k != e.p.revisionKey(revB) {
		t.Fatalf("B not confirmed by the read: %v", k)
	}
	e.expect(t, 1, mPending) // confirmed, but A's transaction is unresolved
	e.expect(t, time.Minute.Seconds(), mOldest)
	e.expectHist(t, 0, 0)

	e.clock.Advance(time.Minute)
	outcomeA = WaitReverted
	e.c.mu.Lock()
	e.c.record, e.c.recordSig = nil, nil
	e.c.mu.Unlock()
	// The clock moves while B is signed, later in the same pass, so the timer
	// must have restarted at the read that dropped the confirmation, not at the
	// next state change.
	e.s.onSign = func() {
		e.s.onSign = nil
		e.clock.Advance(30 * time.Second)
	}
	drainQueue(ctx, e.p, 1)
	if k := confirmedKey(e.p, id); k != nil {
		t.Fatalf("confirmation not dropped by the non-matching read: %v", k)
	}
	e.expectHist(t, 1, (2 * time.Minute).Seconds()) // settled briefly when A resolved
	e.expect(t, 1, mPending)
	e.expect(t, 30, mOldest)

	e.clock.Advance(150 * time.Second)
	e.expect(t, (3 * time.Minute).Seconds(), mOldest)
}

// TestBlockedGauge: the gauge follows the most recent in-flight gate check.
func TestBlockedGauge(t *testing.T) {
	e := newMetricsEnv(t)
	ctx := context.Background()
	e.p.becomeLeader()
	e.expect(t, 0, mBlocked)

	e.script.set(7, 8, nil)
	_ = e.p.Enqueue(desired("api", 0x11, "uid-1"))
	drainQueue(ctx, e.p, 1)
	e.expect(t, 1, mBlocked)
	e.expect(t, 0, mPrepares)

	e.script.set(8, 8, nil)
	drainQueue(ctx, e.p, 5)
	e.expect(t, 0, mBlocked)
	e.expect(t, 1, mPrepares)
	e.expect(t, 0, mPending)
}

// TestScrapeDuringProcessing is a stress test for -race: a goroutine scrapes and
// runs the ready check continuously while passes run. Overlap is left to the
// scheduler on purpose. Forcing it would need synchronisation between the two
// sides, and that synchronisation would order exactly the accesses the race
// detector is meant to check. The job runs it 20 times under -race.
func TestScrapeDuringProcessing(t *testing.T) {
	e := newMetricsEnv(t)
	ctx := context.Background()
	e.p.becomeLeader()
	check, err := e.p.NewReadyCheck(time.Minute)
	if err != nil {
		t.Fatalf("NewReadyCheck: %v", err)
	}

	var scrapes, gatherErrs atomic.Int64

	done := make(chan struct{})
	started := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-done:
				return
			default:
			}
			// Keep scraping until done; errors are counted and asserted after.
			if _, err := e.reg.Gather(); err != nil {
				gatherErrs.Add(1)
			}
			_ = check(nil)
			if scrapes.Add(1) == 1 {
				close(started)
			}
		}
	}()
	// Only the start is synchronised, so the scraper is running before the
	// passes begin; nothing orders its reads against the passes themselves.
	<-started

	names := []string{"api", "web", "worker"}
	for i := 0; i < 30; i++ {
		if i%3 == 0 {
			e.c.waitOut = WaitUnknown
		} else {
			e.c.waitOut = WaitMinedSuccess
		}
		for j, n := range names {
			_ = e.p.Enqueue(desired(n, byte(i*3+j+1), "uid-"+n))
		}
		e.clock.Advance(time.Second)
		drainQueue(ctx, e.p, 10)
	}
	close(done)
	wg.Wait()
	if n := gatherErrs.Load(); n > 0 {
		t.Fatalf("Gather failed %d time(s)", n)
	}
}

// TestNoteStateTouchesOnlyObservability: noteState writes pendingSince and
// nothing else, for workloads in every shape that matters.
func TestNoteStateTouchesOnlyObservability(t *testing.T) {
	p, _, _ := newTestPublisher(t)
	clock := &fakeClock{t: metricsT0.Add(-2 * time.Hour)}
	p.now = clock.Now
	p.becomeLeader() // two hours before the states below, so leaderSince never caps them
	clock.Set(metricsT0)
	reg := prometheus.NewRegistry()
	if err := p.RegisterMetrics(reg); err != nil {
		t.Fatalf("RegisterMetrics: %v", err)
	}

	key := RevisionKey{Version: 2, ConfigHash: [32]byte{1}}
	other := RevisionKey{Version: 2, ConfigHash: [32]byte{2}}
	tx := fakeTx{hash: "0xa", nonce: 3}
	ptr := func(k RevisionKey) *RevisionKey { return &k }
	earlier := metricsT0.Add(-time.Hour)

	cases := []struct {
		name      string
		st        workloadState
		wantSince time.Time
	}{
		{"never desired", workloadState{}, time.Time{}},
		{"newly pending", workloadState{seq: 1, key: key, desired: desired("a", 1, "u")}, metricsT0},
		{"still pending", workloadState{seq: 2, key: key, pendingSince: earlier}, earlier},
		{"settled", workloadState{seq: 3, key: key, confirmed: ptr(key)}, time.Time{}},
		{"settles now", workloadState{seq: 4, key: key, confirmed: ptr(key), signature: []byte{9}, pendingSince: earlier}, time.Time{}},
		{"confirmed other", workloadState{seq: 5, key: key, confirmed: ptr(other), prepared: tx, signature: []byte{1, 2}}, metricsT0},
		{"confirmed, unresolved", workloadState{
			seq: 6, key: key, confirmed: ptr(key), prepared: tx,
			sent: []sentTx{{tx: tx, key: key, overlapped: true}, {tx: fakeTx{hash: "0xb"}, key: other}},
		}, metricsT0},
	}
	deepCopy := func(s workloadState) workloadState {
		c := s
		if s.confirmed != nil {
			c.confirmed = ptr(*s.confirmed)
		}
		c.signature = append([]byte(nil), s.signature...)
		if s.signature == nil {
			c.signature = nil
		}
		c.sent = append([]sentTx(nil), s.sent...)
		if s.sent == nil {
			c.sent = nil
		}
		return c
	}

	for i, tc := range cases {
		id := [32]byte{byte(i + 1)}
		st := deepCopy(tc.st)
		p.state[id] = &st
		before := deepCopy(tc.st)

		p.mu.Lock()
		p.noteState(id)
		p.mu.Unlock()

		after := deepCopy(*p.state[id])
		if !after.pendingSince.Equal(tc.wantSince) {
			t.Errorf("%s: pendingSince = %v, want %v", tc.name, after.pendingSince, tc.wantSince)
		}
		before.pendingSince, after.pendingSince = time.Time{}, time.Time{}
		if !reflect.DeepEqual(before, after) {
			t.Errorf("%s: noteState changed more than pendingSince:\nbefore %+v\nafter  %+v", tc.name, before, after)
		}
	}

	// A workload that does not exist is not created.
	n := len(p.state)
	p.mu.Lock()
	p.noteState([32]byte{0xff})
	p.mu.Unlock()
	if len(p.state) != n {
		t.Errorf("noteState created a workload")
	}

	// Only "settles now" went from pending to settled.
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatalf("gather: %v", err)
	}
	for _, mf := range mfs {
		if mf.GetName() == "pod_publisher_confirmation_duration_seconds" {
			h := mf.GetMetric()[0].GetHistogram()
			if h.GetSampleCount() != 1 || h.GetSampleSum() != time.Hour.Seconds() {
				t.Errorf("histogram count=%d sum=%v, want 1 observation of 3600s", h.GetSampleCount(), h.GetSampleSum())
			}
		}
	}
}
