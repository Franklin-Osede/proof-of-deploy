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
	"math/big"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	ethtypes "github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
)

// mineAtNonce mines a plain self-transfer from the TEST_ETH_PRIVATE_KEY account
// at the given nonce and waits for it.
func (r *realChain) mineAtNonce(t *testing.T, nonce uint64) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	key := mustKey(t, r.priv)
	from := crypto.PubkeyToAddress(key.PublicKey)
	gasPrice, err := r.ec.SuggestGasPrice(ctx)
	if err != nil {
		t.Fatalf("gas price: %v", err)
	}
	// Double the suggestion so the node never refuses it as underpriced.
	gasPrice.Mul(gasPrice, big.NewInt(2))
	tx, err := ethtypes.SignTx(
		ethtypes.NewTx(&ethtypes.LegacyTx{Nonce: nonce, To: &from, Value: big.NewInt(0), Gas: 21000, GasPrice: gasPrice}),
		ethtypes.LatestSignerForChainID(r.chainID), key)
	if err != nil {
		t.Fatalf("sign competing tx: %v", err)
	}
	if err := r.ec.SendTransaction(ctx, tx); err != nil {
		t.Fatalf("send competing tx: %v", err)
	}
	if _, err := bind.WaitMined(ctx, r.ec, tx); err != nil {
		t.Fatalf("competing tx not mined: %v", err)
	}
}

// TestWaitReportsNonceTaken: a transaction prepared at nonce N is never sent,
// and another transaction mines at N. The prepared one can never mine, and
// Wait must say so at once rather than after the publish timeout.
func TestWaitReportsNonceTaken(t *testing.T) {
	rc := newRealChain(t)
	w := rc.writer(t, rc.priv)
	ctx := context.Background()

	prep, err := w.Prepare(ctx, b32(0x61), 2, b32(0x62), b32(0x63), []byte{0x30, 0x45}, b32(0x64))
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}
	rc.mineAtNonce(t, prep.tx.Nonce())

	waitCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	start := time.Now()
	res := w.Wait(waitCtx, prep)
	elapsed := time.Since(start)
	if res.Outcome != OutcomeNonceTaken {
		t.Fatalf("outcome = %s after %s, want nonce-taken", res.Outcome, elapsed)
	}
	if elapsed > 10*time.Second {
		t.Errorf("nonce-taken reported after %s; it must not wait for a receipt", elapsed)
	}
}

// TestWaitOwnMinedTxIsNotNonceTaken: once our own transaction has mined, the
// account's nonce is past it and stays past it. That must never read as
// "taken": its receipt exists, so it is mined-success, however often it is
// asked about and however far the nonce has moved on.
func TestWaitOwnMinedTxIsNotNonceTaken(t *testing.T) {
	rc := newRealChain(t)
	w := rc.writer(t, rc.priv)
	ctx := context.Background()

	prep, err := w.Prepare(ctx, b32(0x51), 2, b32(0x52), b32(0x53), []byte{0x30, 0x45}, b32(0x54))
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}
	if sent, err := w.Send(ctx, prep); err != nil || sent.Outcome != SubmitAccepted {
		t.Fatalf("send not accepted: %+v, %v", sent, err)
	}

	wait := func(stage string) {
		t.Helper()
		waitCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		res := w.Wait(waitCtx, prep)
		if res.Outcome != OutcomeMinedSuccess {
			t.Fatalf("%s: outcome = %s, want mined-success", stage, res.Outcome)
		}
		if res.BlockNumber == 0 || res.GasUsed == 0 {
			t.Errorf("%s: receipt details missing: %+v", stage, res)
		}
	}
	wait("after mining")

	rc.mineAtNonce(t, prep.tx.Nonce()+1)
	wait("after the nonce moved on")
}
