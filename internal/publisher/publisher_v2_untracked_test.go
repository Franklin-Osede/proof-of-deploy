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
	"sync"
	"testing"

	"k8s.io/client-go/util/workqueue"
)

func TestUntrackedNonce(t *testing.T) {
	cases := []struct {
		name            string
		latest, pending uint64
		tracked         []uint64
		want            bool
	}{
		{"empty range", 5, 5, nil, false},
		{"pending behind latest", 6, 5, nil, false},
		{"one untracked", 5, 6, nil, true},
		{"all tracked", 5, 8, []uint64{5, 6, 7}, false},
		{"one gap", 5, 8, []uint64{5, 7}, true},
		{"gap at the start", 5, 8, []uint64{6, 7}, true},
		{"gap at the end", 5, 8, []uint64{5, 6}, true},
		// A tracked handle outside the range (evicted, or mined and not yet
		// waited on) must not stand in for the untracked nonce in it.
		{"tracked outside the range", 5, 6, []uint64{4}, true},
		{"tracked outside, range covered", 5, 6, []uint64{4, 5, 9}, false},
	}
	for _, tc := range cases {
		tracked := map[uint64]bool{}
		for _, n := range tc.tracked {
			tracked[n] = true
		}
		if got := untrackedNonce(tc.latest, tc.pending, tracked); got != tc.want {
			t.Errorf("%s: untrackedNonce(%d, %d, %v) = %v, want %v",
				tc.name, tc.latest, tc.pending, tc.tracked, got, tc.want)
		}
	}
}

// inFlightScript lets a test change what InFlight reports between passes.
type inFlightScript struct {
	mu              sync.Mutex
	latest, pending uint64
	err             error
}

func (s *inFlightScript) set(latest, pending uint64, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.latest, s.pending, s.err = latest, pending, err
}

func (s *inFlightScript) read() (uint64, uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.latest, s.pending, s.err
}

func zeroDelayPublisher(t *testing.T) (*PublisherV2, *fakeChain, *fakeSigner, *inFlightScript) {
	t.Helper()
	p, c, s := newTestPublisher(t)
	p.queue = workqueue.NewRateLimitingQueue(workqueue.NewItemExponentialFailureRateLimiter(0, 0))
	t.Cleanup(p.queue.ShutDown)
	script := &inFlightScript{}
	c.inFlight = script.read
	return p, c, s, script
}

func confirmedKey(p *PublisherV2, id [32]byte) *RevisionKey {
	p.mu.Lock()
	defer p.mu.Unlock()
	if st, ok := p.state[id]; ok && st.confirmed != nil {
		k := *st.confirmed
		return &k
	}
	return nil
}

// TestUntrackedInFlightBlocksPrepare: while a transaction of ours that nothing
// tracks is in flight, no new attempt is prepared. Once the node shows the gap
// closed, exactly one attempt is prepared and confirmed.
func TestUntrackedInFlightBlocksPrepare(t *testing.T) {
	p, c, _, script := zeroDelayPublisher(t)
	rev := desired("api", 0x31, "uid-1")
	id := mustID(t, rev)
	ctx := context.Background()

	script.set(7, 8, nil)
	_ = p.Enqueue(rev)
	if n := drainQueue(ctx, p, 5); n != 5 {
		t.Fatalf("blocked workload ran %d passes, want 5 (it must stay queued)", n)
	}
	if c.prepares != 0 || c.sends != 0 {
		t.Fatalf("untracked in flight: prepares %d, sends %d; want none", c.prepares, c.sends)
	}
	if p.queue.Len() != 1 {
		t.Fatalf("blocked workload left the queue: length %d", p.queue.Len())
	}

	script.set(8, 8, nil)
	drainQueue(ctx, p, 10)
	if c.prepares != 1 || c.sends != 1 {
		t.Fatalf("after the gap closed: prepares %d, sends %d; want 1, 1", c.prepares, c.sends)
	}
	if k := confirmedKey(p, id); k == nil || *k != p.revisionKey(rev) {
		t.Fatalf("not confirmed after publishing: %v", k)
	}
	if p.queue.Len() != 0 {
		t.Fatalf("queue did not drain: length %d", p.queue.Len())
	}
}

// TestUntrackedInFlightKeepsConfirmedWorkloadReading: A is on chain and
// matches, but something untracked is in flight. The confirmation must not
// end the work. When that transaction turns out to have written B, A is
// published again.
func TestUntrackedInFlightKeepsConfirmedWorkloadReading(t *testing.T) {
	p, c, s, script := zeroDelayPublisher(t)
	revA := desired("api", 0x41, "uid-1")
	revB := desired("api", 0x42, "uid-1")
	keyA, keyB := p.revisionKey(revA), p.revisionKey(revB)
	id := mustID(t, revA)
	ctx := context.Background()
	sigA := s.sign(t, p, revA)
	c.setRecord(keyA, sigA)
	c.onWait = func(c *fakeChain, tx PreparedTx) { c.setRecord(keyA, sigA) }

	script.set(3, 4, nil)
	_ = p.Enqueue(revA)
	if n := drainQueue(ctx, p, 5); n != 5 {
		t.Fatalf("workload ran %d passes while blocked, want 5 (it must keep being processed)", n)
	}
	if p.queue.Len() != 1 {
		t.Fatalf("confirmed workload left the queue while untracked work was in flight: length %d", p.queue.Len())
	}
	if c.prepares != 0 {
		t.Fatalf("A matched on chain but was prepared %d time(s)", c.prepares)
	}
	// Re-enqueueing the same revision is not dropped as confirmed either.
	_ = p.Enqueue(revA)

	// The untracked transaction mines: it wrote B.
	c.setRecord(keyB, s.sign(t, p, revB))
	script.set(4, 4, nil)
	drainQueue(ctx, p, 10)

	onchain, _ := c.Latest(ctx, id)
	if !onchain.Exists || onchain.Key != keyA {
		t.Fatalf("Deployment is A but the chain holds %+v after the gap closed", onchain.Key)
	}
	if c.prepares != 1 {
		t.Fatalf("prepares %d, want exactly 1", c.prepares)
	}
	if p.queue.Len() != 0 {
		t.Fatalf("queue did not drain: length %d", p.queue.Len())
	}
}

// TestTrackedInFlightDoesNotBlock: our own sent handle is pending and its
// nonce is the in-flight range. That blocks neither another workload's prepare
// nor a confirmation from ending the work.
func TestTrackedInFlightDoesNotBlock(t *testing.T) {
	p, c, _, script := zeroDelayPublisher(t)
	revX := desired("x", 0x51, "uid-x")
	revY := desired("y", 0x52, "uid-y")
	ctx := context.Background()

	// X is sent at nonce 0 and stays pending.
	c.waitOut = WaitUnknown
	_ = p.Enqueue(revX)
	drainQueue(ctx, p, 1)
	if c.prepares != 1 || c.sends != 1 {
		t.Fatalf("setup: X not sent: prepares %d, sends %d", c.prepares, c.sends)
	}
	script.set(0, 1, nil)

	// Y is prepared although nonce 0 is in flight: it is X's.
	_ = p.Enqueue(revY)
	drainQueue(ctx, p, 2)
	if c.prepares != 2 {
		t.Fatalf("Y was not prepared while only our tracked X was in flight: prepares %d", c.prepares)
	}

	// Both mine. Each pass reads the nonces before its own transaction mines,
	// so its own nonce is in flight then; it is tracked, so the confirmation
	// ends the work. latest moves past a nonce only once it has mined.
	script.set(0, 2, nil)
	mined := map[uint64]bool{}
	c.onWait = func(_ *fakeChain, tx PreparedTx) {
		mined[tx.Nonce()] = true
		latest := uint64(0)
		for mined[latest] {
			latest++
		}
		script.set(latest, 2, nil)
	}
	c.waitOut = WaitMinedSuccess
	drainQueue(ctx, p, 10)
	if p.queue.Len() != 0 {
		t.Fatalf("queue did not drain: length %d", p.queue.Len())
	}
	for _, rev := range []Desired{revX, revY} {
		if k := confirmedKey(p, mustID(t, rev)); k == nil || *k != p.revisionKey(rev) {
			t.Fatalf("%s not confirmed", rev.Label)
		}
	}
	if c.prepares != 2 {
		t.Fatalf("prepares %d, want 2", c.prepares)
	}
}

// TestInFlightErrorFailsClosed: when the nonces cannot be read, nothing new is
// prepared and a matching record does not finish the work.
func TestInFlightErrorFailsClosed(t *testing.T) {
	p, c, s, script := zeroDelayPublisher(t)
	rev := desired("api", 0x61, "uid-1")
	id := mustID(t, rev)
	ctx := context.Background()
	script.set(0, 0, errors.New("rpc down"))

	_ = p.Enqueue(rev)
	drainQueue(ctx, p, 5)
	if c.prepares != 0 || c.sends != 0 {
		t.Fatalf("InFlight failed but prepares %d, sends %d", c.prepares, c.sends)
	}
	if p.queue.Len() != 1 {
		t.Fatalf("workload left the queue: length %d", p.queue.Len())
	}

	c.setRecord(p.revisionKey(rev), s.sign(t, p, rev))
	drainQueue(ctx, p, 5)
	if p.queue.Len() != 1 {
		t.Fatalf("matching record finished the work although InFlight failed: queue length %d", p.queue.Len())
	}
	if k := confirmedKey(p, id); k != nil {
		t.Fatalf("confirmation kept although InFlight failed: %v", k)
	}
	if c.prepares != 0 {
		t.Fatalf("prepares %d, want 0", c.prepares)
	}
}

// TestRollbackDuringBlockedPassDoesNotConfirm (found in the T6 review): an
// untracked transaction (B, left over from a restart) is in flight and A is on
// chain. While a pass for A is blocked, the Deployment flips to B and back to
// A, so A is desired again under a newer sequence. The blocked pass must not
// leave A confirmed: once B mines, the chain must end on A again.
func TestRollbackDuringBlockedPassDoesNotConfirm(t *testing.T) {
	p, c, s := newTestPublisher(t)
	p.queue = workqueue.NewRateLimitingQueue(workqueue.NewItemExponentialFailureRateLimiter(0, 0))
	defer p.queue.ShutDown()
	revA := desired("api", 0x11, "uid-1")
	revB := desired("api", 0x22, "uid-1")
	keyA, keyB := p.revisionKey(revA), p.revisionKey(revB)
	id := mustID(t, revA)
	ctx := context.Background()
	sigA, sigB := s.sign(t, p, revA), s.sign(t, p, revB)

	c.setRecord(keyA, sigA)
	var mu sync.Mutex
	calls, mined := 0, false
	c.inFlight = func() (uint64, uint64, error) {
		mu.Lock()
		calls++
		first, done := calls == 1, mined
		mu.Unlock()
		if first {
			// The flip happens after this pass sampled the nonces and before
			// it can confirm.
			_ = p.Enqueue(revB)
			_ = p.Enqueue(revA)
		}
		if done {
			return 1, 1, nil
		}
		return 0, 1, nil // nonce 0 is in flight and nothing tracks it
	}
	_ = p.Enqueue(revA)
	for i := 0; i < 3; i++ {
		drainQueue(ctx, p, 10)
	}
	if c.prepares != 0 {
		t.Fatalf("prepared %d transaction(s) while an untracked one was in flight", c.prepares)
	}

	// B mines and the gap closes.
	c.setRecord(keyB, sigB)
	mu.Lock()
	mined = true
	mu.Unlock()
	c.sendOut, c.waitOut = SendAccepted, WaitMinedSuccess
	c.onWait = func(c *fakeChain, _ PreparedTx) { c.setRecord(keyA, sigA) }
	for i := 0; i < 5; i++ {
		drainQueue(ctx, p, 10)
	}
	oc, err := c.Latest(ctx, id)
	holdsA := err == nil && oc.Exists && oc.Key == keyA && p.recordIsOurs(revA, oc.Signature)
	if !holdsA || p.queue.Len() != 0 {
		t.Fatalf("after a rollback during a blocked pass and B mining, the chain holds A: %v (B: %v), queued %d",
			holdsA, err == nil && oc.Exists && oc.Key == keyB, p.queue.Len())
	}
}

// TestBlockedPassDropsEarlierConfirmation (found in the T6 re-check): A is
// confirmed by an unblocked pass while an older attempt B is still unresolved.
// B then reverts, and an untracked transaction C appears. The blocked pass must
// not leave A's earlier confirmation in place: with B gone, snapshot would skip
// the workload and C's write would go unseen.
func TestBlockedPassDropsEarlierConfirmation(t *testing.T) {
	p, c, s, script := zeroDelayPublisher(t)
	revA := desired("api", 0x71, "uid-1")
	revB := desired("api", 0x72, "uid-1")
	keyA, keyB := p.revisionKey(revA), p.revisionKey(revB)
	id := mustID(t, revA)
	ctx := context.Background()
	sigA := s.sign(t, p, revA)

	// B is sent at nonce 0 and its outcome stays unknown.
	c.waitOut = WaitUnknown
	_ = p.Enqueue(revB)
	drainQueue(ctx, p, 1)
	if c.sends != 1 {
		t.Fatalf("setup: B not sent: sends %d", c.sends)
	}
	hashB := c.prepared[0].Hash()

	// A is desired and already on chain. Nonce 0 is B's, so the pass is not
	// blocked and A is confirmed; B keeps the workload queued.
	script.set(0, 1, nil)
	c.setRecord(keyA, sigA)
	_ = p.Enqueue(revA)
	drainQueue(ctx, p, 1)
	if k := confirmedKey(p, id); k == nil || *k != keyA {
		t.Fatalf("setup: A not confirmed: %v", k)
	}

	// B reverts (nonce 0 is used) and an untracked C is in flight at nonce 1.
	c.waitFor = func(tx PreparedTx) WaitOutcome {
		if tx.Hash() == hashB {
			return WaitReverted
		}
		return WaitMinedSuccess
	}
	script.set(1, 2, nil)
	drainQueue(ctx, p, 3)
	if p.queue.Len() != 1 {
		t.Fatalf("workload left the queue while C was in flight: length %d", p.queue.Len())
	}

	// C mines: it wrote B. The gap closes.
	c.setRecord(keyB, s.sign(t, p, revB))
	script.set(2, 2, nil)
	c.onWait = func(c *fakeChain, _ PreparedTx) { c.setRecord(keyA, sigA) }
	drainQueue(ctx, p, 10)

	oc, _ := c.Latest(ctx, id)
	if !oc.Exists || oc.Key != keyA || p.queue.Len() != 0 {
		t.Fatalf("after C wrote B the chain holds A: %v, queued %d", oc.Exists && oc.Key == keyA, p.queue.Len())
	}
}

// TestBlockedPassDoesNotFirstSendPreparedAttempt (found in the T6 re-check):
// an attempt is prepared but its first Send fails, so nothing was sent. While
// an untracked transaction is in flight, that attempt must not be sent for the
// first time. Once the gap closes it is sent, without preparing another.
func TestBlockedPassDoesNotFirstSendPreparedAttempt(t *testing.T) {
	p, c, s, script := zeroDelayPublisher(t)
	rev := desired("api", 0x81, "uid-1")
	key := p.revisionKey(rev)
	id := mustID(t, rev)
	ctx := context.Background()
	sig := s.sign(t, p, rev)

	c.sendErr = errors.New("connection refused")
	_ = p.Enqueue(rev)
	drainQueue(ctx, p, 1)
	if c.prepares != 1 || c.sends != 1 {
		t.Fatalf("setup: prepares %d, sends %d; want 1, 1", c.prepares, c.sends)
	}

	c.sendErr = nil
	script.set(0, 1, nil)
	c.onWait = func(c *fakeChain, _ PreparedTx) { c.setRecord(key, sig) }
	drainQueue(ctx, p, 5)
	if c.sends != 1 {
		t.Fatalf("an attempt never sent was sent %d time(s) while an untracked transaction was in flight", c.sends-1)
	}
	if p.queue.Len() != 1 {
		t.Fatalf("workload left the queue while blocked: length %d", p.queue.Len())
	}

	script.set(1, 1, nil)
	drainQueue(ctx, p, 10)
	oc, _ := c.Latest(ctx, id)
	if !oc.Exists || oc.Key != key || c.prepares != 1 || c.sends != 2 || p.queue.Len() != 0 {
		t.Fatalf("after the gap closed: on chain %v, prepares %d, sends %d, queued %d; want true, 1, 2, 0",
			oc.Exists && oc.Key == key, c.prepares, c.sends, p.queue.Len())
	}
}
