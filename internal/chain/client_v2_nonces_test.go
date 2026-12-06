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

package chain

import (
	"context"
	"testing"
	"time"
)

// TestNoncesReportsPending: with mining paused, a sent transaction holds the
// one nonce in [latest, pending); once it mines, the range is empty.
func TestNoncesReportsPending(t *testing.T) {
	rc := newRealChain(t)
	if !rc.setAutomine(t, false) {
		t.Skip("node cannot pause mining")
	}
	t.Cleanup(func() { rc.setAutomine(t, true) })
	w := rc.writer(t, rc.priv)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	prep, err := w.Prepare(ctx, b32(0x71), 2, b32(0x72), b32(0x73), []byte{0x30, 0x45}, b32(0x74))
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}
	if sent, err := w.Send(ctx, prep); err != nil || sent.Outcome != SubmitAccepted {
		t.Fatalf("send not accepted: %+v, %v", sent, err)
	}

	latest, pending, err := w.Nonces(ctx)
	if err != nil {
		t.Fatalf("nonces: %v", err)
	}
	if pending != latest+1 {
		t.Fatalf("with one transaction pending: latest %d, pending %d; want pending == latest+1", latest, pending)
	}
	if prep.Nonce() != latest {
		t.Fatalf("pending transaction has nonce %d, want %d", prep.Nonce(), latest)
	}

	if err := rc.ec.Client().CallContext(ctx, nil, "evm_mine"); err != nil {
		t.Fatalf("evm_mine: %v", err)
	}
	latest, pending, err = w.Nonces(ctx)
	if err != nil {
		t.Fatalf("nonces after mining: %v", err)
	}
	if pending != latest {
		t.Fatalf("after mining: latest %d, pending %d; want pending == latest", latest, pending)
	}
}
