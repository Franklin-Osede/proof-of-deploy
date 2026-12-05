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
	"testing"

	"k8s.io/client-go/util/workqueue"
)

// TestRevertAfterCachedConfirmationRereads (R1, found in review of T4): A is
// desired and A1 is sent with an unknown outcome. A valid A record appears, so
// a pass confirms A while A1 is still tracked. Then a transaction we do not
// track writes B, and A1 reverts. The pass that reads B resends A1 and gets
// Reverted. The workload must not stop on the cached confirmation of A: the
// chain must end on A again.
func TestRevertAfterCachedConfirmationRereads(t *testing.T) {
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
	drainQueue(ctx, p, 1)
	p.mu.Lock()
	cachedA := p.state[id].confirmed != nil && *p.state[id].confirmed == keyA
	p.mu.Unlock()
	if !cachedA || p.queue.Len() != 1 {
		t.Fatalf("setup: want A confirmed with A1 still tracked and a retry queued; confirmed A %v, queued %d", cachedA, p.queue.Len())
	}

	// An untracked writer puts B on chain; A1 reverts.
	c.setRecord(keyB, sigB)
	c.sendOut = SendAccepted
	c.waitFor = func(tx PreparedTx) WaitOutcome {
		if tx.Hash() == txA1.Hash() {
			return WaitReverted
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
		t.Fatalf("REVERT CACHE: after reading B and A1 reverting, the chain holds A: %v (B: %v), queued %d",
			holdsA, err == nil && oc.Exists && oc.Key == keyB, p.queue.Len())
	}
}

// TestInvalidRecordAfterCachedConfirmationRereads: as R1, but the untracked
// write keeps A's key with a signature that does not verify (found in the T5
// review). A read that does not show A with our valid signature must drop the
// cached confirmation, so the chain ends on A with a valid signature.
func TestInvalidRecordAfterCachedConfirmationRereads(t *testing.T) {
	p, c, s := newTestPublisher(t)
	p.queue = workqueue.NewRateLimitingQueue(workqueue.NewItemExponentialFailureRateLimiter(0, 0))
	defer p.queue.ShutDown()
	revA := desired("api", 0x11, "uid-1")
	revB := desired("api", 0x22, "uid-1")
	keyA := p.revisionKey(revA)
	id := mustID(t, revA)
	ctx := context.Background()
	sigA, badSig := s.sign(t, p, revA), s.sign(t, p, revB)

	c.sendOut, c.waitOut = SendUnknown, WaitUnknown
	_ = p.Enqueue(revA)
	drainQueue(ctx, p, 1)
	if c.prepares != 1 || c.sends != 1 {
		t.Fatalf("setup: A1 was not sent: prepares %d sends %d", c.prepares, c.sends)
	}
	txA1 := c.prepared[0]

	c.setRecord(keyA, sigA)
	drainQueue(ctx, p, 1)
	p.mu.Lock()
	cachedA := p.state[id].confirmed != nil && *p.state[id].confirmed == keyA
	p.mu.Unlock()
	if !cachedA || p.queue.Len() != 1 {
		t.Fatalf("setup: want A confirmed with A1 still tracked and a retry queued; confirmed A %v, queued %d", cachedA, p.queue.Len())
	}
	if p.recordIsOurs(revA, badSig) {
		t.Fatal("setup: the bad signature verifies for A")
	}

	// An untracked writer puts A's key with a bad signature on chain; A1 reverts.
	c.setRecord(keyA, badSig)
	c.sendOut = SendAccepted
	c.waitFor = func(tx PreparedTx) WaitOutcome {
		if tx.Hash() == txA1.Hash() {
			return WaitReverted
		}
		c.setRecord(keyA, sigA)
		return WaitMinedSuccess
	}
	for i := 0; i < 5; i++ {
		drainQueue(ctx, p, 10)
	}
	oc, err := c.Latest(ctx, id)
	valid := err == nil && oc.Exists && oc.Key == keyA && p.recordIsOurs(revA, oc.Signature)
	if !valid || p.queue.Len() != 0 {
		t.Fatalf("after an invalid A record and A1 reverting, the chain holds A with a valid signature: %v, queued %d",
			valid, p.queue.Len())
	}
}
