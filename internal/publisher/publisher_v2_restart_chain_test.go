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
	"time"

	"github.com/go-logr/logr"
)

// TestRestartWithPendingSupersededTx (G11): A is on chain. B is sent and still
// pending when the operator restarts. After the restart the Deployment is back
// at A. The new process reads A on chain; then B mines. The chain must end on A
// within a few passes.
//
// The node's automine is switched off so B stays pending, and the restart is a
// second PublisherV2 with the same signer and an empty memory.
func TestRestartWithPendingSupersededTx(t *testing.T) {
	env := newNodeEnv(t)
	s := newFakeSigner(t)
	rpc := env.ec.Client()
	setAutomine := func(on bool) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := rpc.CallContext(ctx, nil, "evm_setAutomine", on); err != nil {
			t.Fatalf("evm_setAutomine(%v): %v", on, err)
		}
	}
	t.Cleanup(func() { setAutomine(true) })

	revA := desired("api", 0x41, "uid-g11")
	revB := desired("api", 0x42, "uid-g11")
	id := mustID(t, revA)
	pass := func(p *PublisherV2, d time.Duration) error {
		ctx, cancel := context.WithTimeout(context.Background(), d)
		defer cancel()
		_, err := p.process(ctx, id)
		return err
	}
	holds := func(p *PublisherV2, rev Desired) bool {
		got, err := env.client.LatestAttestation(context.Background(), id)
		if err != nil {
			t.Fatalf("read record: %v", err)
		}
		return got.Exists && got.ConfigHash == p.revisionKey(rev).ConfigHash
	}

	// First process: A is published and mined.
	p1, err := NewV2(s, NewChainV2(env.client), logr.Discard())
	if err != nil {
		t.Fatalf("NewV2: %v", err)
	}
	_ = p1.Enqueue(revA)
	if err := pass(p1, 20*time.Second); err != nil || !holds(p1, revA) {
		t.Fatalf("setup: A not published: err %v", err)
	}

	// B is sent and stays pending.
	setAutomine(false)
	_ = p1.Enqueue(revB)
	_ = pass(p1, 3*time.Second)
	if holds(p1, revB) {
		t.Fatal("setup: B mined although automine is off")
	}

	// Restart: a new process with empty memory; the Deployment is back at A.
	p2, err := NewV2(s, NewChainV2(env.client), logr.Discard())
	if err != nil {
		t.Fatalf("NewV2: %v", err)
	}
	_ = p2.Enqueue(revA)
	firstErr := pass(p2, 5*time.Second)
	t.Logf("after restart, first pass: err=%v chain holds A=%v", firstErr, holds(p2, revA))

	// B mines.
	setAutomine(true)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := rpc.CallContext(ctx, nil, "evm_mine"); err != nil {
		t.Fatalf("evm_mine: %v", err)
	}
	if !holds(p2, revB) {
		t.Fatal("setup: B did not mine")
	}

	const passes = 4
	for i := 0; i < passes; i++ {
		err := pass(p2, 10*time.Second)
		t.Logf("pass %d after B mined: err=%v", i+1, err)
		if holds(p2, revA) {
			return
		}
	}
	t.Fatalf("RESTART: the Deployment is A but after %d passes the chain holds B, which was pending at restart", passes)
}
