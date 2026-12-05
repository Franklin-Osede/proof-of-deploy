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
	"fmt"
	"strings"
	"testing"

	"k8s.io/client-go/util/workqueue"
)

// TestNonceTakenStartsAFreshAttempt: A's transaction is sent with an unknown
// outcome, then its Wait reports that its nonce was taken. It can never mine,
// so exactly one new transaction is prepared for A, and A is confirmed once
// that one mines, without any further Enqueue.
func TestNonceTakenStartsAFreshAttempt(t *testing.T) {
	p, c, s := newTestPublisher(t)
	p.queue = workqueue.NewRateLimitingQueue(workqueue.NewItemExponentialFailureRateLimiter(0, 0))
	defer p.queue.ShutDown()
	revA := desired("api", 0x11, "uid-1")
	keyA := p.revisionKey(revA)
	id := mustID(t, revA)
	ctx := context.Background()
	sigA := s.sign(t, p, revA)

	c.sendOut, c.waitOut = SendUnknown, WaitUnknown
	_ = p.Enqueue(revA)
	drainQueue(ctx, p, 1)
	if c.prepares != 1 || c.sends != 1 {
		t.Fatalf("setup: A1 was not sent: prepares %d sends %d", c.prepares, c.sends)
	}
	txA1 := c.prepared[0]

	takenReported := false
	c.sendOut = SendAccepted
	c.waitFor = func(tx PreparedTx) WaitOutcome {
		if tx.Hash() == txA1.Hash() {
			takenReported = true
			return WaitNonceTaken
		}
		c.setRecord(keyA, sigA)
		return WaitMinedSuccess
	}
	drainQueue(ctx, p, 10)

	p.mu.Lock()
	st := p.state[id]
	confirmed, sent, prepared := st.confirmed, len(st.sent), st.prepared
	p.mu.Unlock()
	if !takenReported || c.prepares != 2 {
		t.Fatalf("nonce taken reported: %v; prepares %d, want exactly 2 (A1 and one fresh attempt); prepared %v",
			takenReported, c.prepares, c.prepared)
	}
	if fresh := c.prepared[1]; fresh.Hash() == txA1.Hash() ||
		!strings.HasSuffix(fresh.Hash(), fmt.Sprintf("cfg%x", keyA.ConfigHash[0])) {
		t.Fatalf("fresh attempt %s is not a new transaction for A", fresh.Hash())
	}
	if confirmed == nil || *confirmed != keyA || sent != 0 || prepared != nil || p.queue.Len() != 0 {
		t.Fatalf("A not confirmed after the fresh attempt mined: confirmed %v, sent %d, prepared %v, queued %d",
			confirmed, sent, prepared, p.queue.Len())
	}
}

// TestNonceTakenDropsRetainedHandle: A's transaction is sent (unknown) and then
// superseded by B, so it is retained in sent and re-checked. When its Wait
// reports that its nonce was taken it can never mine: it leaves sent, and
// nothing is prepared for A, which is no longer desired.
func TestNonceTakenDropsRetainedHandle(t *testing.T) {
	p, c, s := newTestPublisher(t)
	p.queue = workqueue.NewRateLimitingQueue(workqueue.NewItemExponentialFailureRateLimiter(0, 0))
	defer p.queue.ShutDown()
	revA := desired("api", 0x11, "uid-1")
	revB := desired("api", 0x22, "uid-1")
	keyA, keyB := p.revisionKey(revA), p.revisionKey(revB)
	id := mustID(t, revA)
	ctx := context.Background()
	forA := fmt.Sprintf("cfg%x", keyA.ConfigHash[0])

	c.sendOut, c.waitOut = SendUnknown, WaitUnknown
	_ = p.Enqueue(revA)
	drainQueue(ctx, p, 1)
	if c.prepares != 1 || c.sends != 1 {
		t.Fatalf("setup: A1 was not sent: prepares %d sends %d", c.prepares, c.sends)
	}
	txA1 := c.prepared[0]
	_ = p.Enqueue(revB)
	drainQueue(ctx, p, 1)
	if c.prepares != 2 || c.sends != 2 {
		t.Fatalf("setup: B1 was not sent: prepares %d sends %d", c.prepares, c.sends)
	}

	// While A1's outcome is still unknown, superseding A must not drop it.
	drainQueue(ctx, p, 3)
	p.mu.Lock()
	keptWhileUnknown := p.state[id].sentIndex(txA1) >= 0
	p.mu.Unlock()
	if !keptWhileUnknown {
		t.Fatalf("A1 %s dropped while its outcome was still unknown", txA1.Hash())
	}

	sigB := s.sign(t, p, revB)
	c.sendOut = SendAccepted
	a1NonceTaken := 0
	c.waitFor = func(tx PreparedTx) WaitOutcome {
		if tx.Hash() == txA1.Hash() {
			a1NonceTaken++
			return WaitNonceTaken
		}
		c.setRecord(keyB, sigB)
		return WaitMinedSuccess
	}
	drainQueue(ctx, p, 10)

	p.mu.Lock()
	st := p.state[id]
	retained := st.sentIndex(txA1) >= 0
	sent, confirmed := len(st.sent), st.confirmed
	p.mu.Unlock()
	var forARevision []string
	for _, tx := range c.prepared[1:] {
		if strings.HasSuffix(tx.Hash(), forA) {
			forARevision = append(forARevision, tx.Hash())
		}
	}
	if a1NonceTaken == 0 {
		t.Fatalf("A1 %s was never re-checked, so nonce taken was never reported for it", txA1.Hash())
	}
	if retained || sent != 0 {
		t.Fatalf("A1 %s still tracked after its nonce was taken: retained %v, sent %d", txA1.Hash(), retained, sent)
	}
	if len(forARevision) != 0 {
		t.Fatalf("prepared %v for the superseded revision A", forARevision)
	}
	if confirmed == nil || *confirmed != keyB || p.queue.Len() != 0 {
		t.Fatalf("B not confirmed: confirmed %v, queued %d", confirmed, p.queue.Len())
	}
}

// TestNonceTakenOnMatchingRecordRereads: A is desired and A1 is sent with an
// unknown outcome. A record for A appears (written by a transaction we do not
// track), so the next pass reads A and re-checks A1, which reports that its
// nonce was taken. The transaction that took the nonce wrote B, after the read.
// Confirming A from that read would stop with the chain holding B; the pass
// must read again and publish A.
func TestNonceTakenOnMatchingRecordRereads(t *testing.T) {
	p, c, s := newTestPublisher(t)
	p.queue = workqueue.NewRateLimitingQueue(workqueue.NewItemExponentialFailureRateLimiter(0, 0))
	defer p.queue.ShutDown()
	revA := desired("api", 0x11, "uid-1")
	revB := desired("api", 0x22, "uid-1")
	keyA, keyB := p.revisionKey(revA), p.revisionKey(revB)
	id := mustID(t, revA)
	ctx := context.Background()
	sigA, sigB := s.sign(t, p, revA), s.sign(t, p, revB)

	c.sendOut, c.waitOut = SendUnknown, WaitUnknown
	_ = p.Enqueue(revA)
	drainQueue(ctx, p, 1)
	if c.prepares != 1 || c.sends != 1 {
		t.Fatalf("setup: A1 was not sent: prepares %d sends %d", c.prepares, c.sends)
	}
	txA1 := c.prepared[0]

	c.setRecord(keyA, sigA)
	c.sendOut = SendAccepted
	c.waitFor = func(tx PreparedTx) WaitOutcome {
		if tx.Hash() == txA1.Hash() {
			c.setRecord(keyB, sigB)
			return WaitNonceTaken
		}
		c.setRecord(keyA, sigA)
		return WaitMinedSuccess
	}
	for i := 0; i < 5; i++ {
		drainQueue(ctx, p, 10)
	}

	oc, err := c.Latest(ctx, id)
	holdsA := err == nil && oc.Exists && oc.Key == keyA && p.recordIsOurs(revA, oc.Signature)
	if !holdsA || p.queue.Len() != 0 {
		t.Fatalf("after A1's nonce was taken by a write of B, the chain holds A: %v (B: %v), queued %d",
			holdsA, err == nil && oc.Exists && oc.Key == keyB, p.queue.Len())
	}
}

// TestNonceTakenAfterCachedConfirmationRereads: as above, but A was already
// confirmed by an earlier pass while A1 was still unknown. A1 is re-checked
// (unknown), A is confirmed from the record and the pass retries because A1
// is still tracked. On the next pass the transaction that took A1's nonce
// writes B and A1 reports nonce taken. The retry must not be skipped because
// of the earlier confirmation: it must read B and publish A again.
func TestNonceTakenAfterCachedConfirmationRereads(t *testing.T) {
	p, c, s := newTestPublisher(t)
	p.queue = workqueue.NewRateLimitingQueue(workqueue.NewItemExponentialFailureRateLimiter(0, 0))
	defer p.queue.ShutDown()
	revA := desired("api", 0x11, "uid-1")
	revB := desired("api", 0x22, "uid-1")
	keyA, keyB := p.revisionKey(revA), p.revisionKey(revB)
	id := mustID(t, revA)
	ctx := context.Background()
	sigA, sigB := s.sign(t, p, revA), s.sign(t, p, revB)

	c.sendOut, c.waitOut = SendUnknown, WaitUnknown
	_ = p.Enqueue(revA)
	drainQueue(ctx, p, 1)
	if c.prepares != 1 || c.sends != 1 {
		t.Fatalf("setup: A1 was not sent: prepares %d sends %d", c.prepares, c.sends)
	}
	txA1 := c.prepared[0]

	// The record for A appears; A1 itself is still unknown on the next check.
	c.setRecord(keyA, sigA)
	a1Checks := 0
	c.sendOut = SendAccepted
	c.waitFor = func(tx PreparedTx) WaitOutcome {
		if tx.Hash() == txA1.Hash() {
			a1Checks++
			if a1Checks == 1 {
				return WaitUnknown
			}
			c.setRecord(keyB, sigB)
			return WaitNonceTaken
		}
		c.setRecord(keyA, sigA)
		return WaitMinedSuccess
	}
	drainQueue(ctx, p, 1)
	p.mu.Lock()
	cachedA := p.state[id].confirmed != nil && *p.state[id].confirmed == keyA
	p.mu.Unlock()
	if !cachedA || a1Checks != 1 || p.queue.Len() != 1 {
		t.Fatalf("setup: want A confirmed with A1 still tracked and a retry queued; confirmed A %v, A1 checks %d, queued %d",
			cachedA, a1Checks, p.queue.Len())
	}

	for i := 0; i < 5; i++ {
		drainQueue(ctx, p, 10)
	}
	oc, err := c.Latest(ctx, id)
	holdsA := err == nil && oc.Exists && oc.Key == keyA && p.recordIsOurs(revA, oc.Signature)
	if !holdsA || p.queue.Len() != 0 {
		t.Fatalf("after A1's nonce was taken by a write of B, with A already confirmed, the chain holds A: %v (B: %v), A1 checks %d, queued %d",
			holdsA, err == nil && oc.Exists && oc.Key == keyB, a1Checks, p.queue.Len())
	}
}
