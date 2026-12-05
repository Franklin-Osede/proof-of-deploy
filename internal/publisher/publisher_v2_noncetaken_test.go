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

	sigB := s.sign(t, p, revB)
	c.sendOut = SendAccepted
	c.waitFor = func(tx PreparedTx) WaitOutcome {
		if tx.Hash() == txA1.Hash() {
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
