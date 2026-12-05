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
	"crypto/ecdsa"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	"github.com/ethereum/go-ethereum/common"
	ethtypes "github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethclient"
	"github.com/go-logr/logr"

	"github.com/franklin1014/proof-of-deploy/internal/chain"
)

// These tests drive PublisherV2 through the real chain adapter and client
// against a throwaway node (Hardhat in CI). They skip unless TEST_ETH_RPC_URL
// and TEST_ETH_PRIVATE_KEY are set, like the chain package's node tests.

// lostFirstSend wraps the real adapter. The first Send reports the adapter's
// own "delivery unknown" outcome without broadcasting, which is what a send
// whose response was lost looks like from the publisher. Every later call goes
// to the real adapter unchanged.
type lostFirstSend struct {
	ChainV2

	mu       sync.Mutex
	dropped  bool
	prepares int
	sends    int
}

func (w *lostFirstSend) Prepare(ctx context.Context, id [32]byte, key RevisionKey, sig []byte) (PreparedTx, error) {
	w.mu.Lock()
	w.prepares++
	w.mu.Unlock()
	return w.ChainV2.Prepare(ctx, id, key, sig)
}

func (w *lostFirstSend) Send(ctx context.Context, p PreparedTx) (SendOutcome, error) {
	w.mu.Lock()
	w.sends++
	first := !w.dropped
	w.dropped = true
	w.mu.Unlock()
	if first {
		return SendUnknown, nil
	}
	return w.ChainV2.Send(ctx, p)
}

type nodeEnv struct {
	ec      *ethclient.Client
	client  *chain.ClientV2
	key     string
	chainID *big.Int
	addr    common.Address
}

// newNodeEnv deploys a fresh AttestationRegistryV2 whose publisher is the
// TEST_ETH_PRIVATE_KEY account, and returns a writer client for it.
func newNodeEnv(t *testing.T) *nodeEnv {
	t.Helper()
	rpc := os.Getenv("TEST_ETH_RPC_URL")
	priv := os.Getenv("TEST_ETH_PRIVATE_KEY")
	if rpc == "" || priv == "" {
		t.Skip("set TEST_ETH_RPC_URL and TEST_ETH_PRIVATE_KEY to run against a real node")
	}
	raw, err := os.ReadFile(filepath.Clean(
		"../../contracts/artifacts/contracts/AttestationRegistryV2.sol/AttestationRegistryV2.json"))
	if err != nil {
		t.Skipf("compiled artifact not found (run `make contracts-compile`): %v", err)
	}
	var artifact struct {
		ABI      json.RawMessage `json:"abi"`
		Bytecode string          `json:"bytecode"`
	}
	if err := json.Unmarshal(raw, &artifact); err != nil {
		t.Fatalf("parse artifact: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	ec, err := ethclient.DialContext(ctx, rpc)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(ec.Close)
	chainID, err := ec.ChainID(ctx)
	if err != nil {
		t.Fatalf("chain id: %v", err)
	}
	key, err := crypto.HexToECDSA(strings.TrimPrefix(priv, "0x"))
	if err != nil {
		t.Fatalf("parse key: %v", err)
	}
	auth, err := bind.NewKeyedTransactorWithChainID(key, chainID)
	if err != nil {
		t.Fatalf("transactor: %v", err)
	}
	parsed, err := abi.JSON(strings.NewReader(string(artifact.ABI)))
	if err != nil {
		t.Fatalf("parse ABI: %v", err)
	}
	addr, tx, _, err := bind.DeployContract(auth, parsed, common.FromHex(artifact.Bytecode),
		ec, crypto.PubkeyToAddress(key.PublicKey))
	if err != nil {
		t.Fatalf("deploy: %v", err)
	}
	if _, err := bind.WaitMined(ctx, ec, tx); err != nil {
		t.Fatalf("deploy not mined: %v", err)
	}
	client, err := chain.NewWriterV2(ctx, rpc, addr.Hex(), priv, chainID)
	if err != nil {
		t.Fatalf("writer: %v", err)
	}
	t.Cleanup(client.Close)
	return &nodeEnv{ec: ec, client: client, key: priv, chainID: chainID, addr: addr}
}

// takeNonce mines a plain self-transfer from the publisher account at the given
// nonce, so a transaction already signed for that nonce can no longer mine.
func (e *nodeEnv) takeNonce(t *testing.T, nonce uint64) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	key, err := crypto.HexToECDSA(strings.TrimPrefix(e.key, "0x"))
	if err != nil {
		t.Fatalf("parse key: %v", err)
	}
	from := crypto.PubkeyToAddress(key.PublicKey)
	gasPrice, err := e.ec.SuggestGasPrice(ctx)
	if err != nil {
		t.Fatalf("gas price: %v", err)
	}
	// Double the suggestion so the node never refuses it as underpriced.
	gasPrice.Mul(gasPrice, big.NewInt(2))
	tx, err := ethtypes.SignTx(
		ethtypes.NewTx(&ethtypes.LegacyTx{Nonce: nonce, To: &from, Value: big.NewInt(0), Gas: 21000, GasPrice: gasPrice}),
		ethtypes.LatestSignerForChainID(e.chainID), key)
	if err != nil {
		t.Fatalf("sign competing tx: %v", err)
	}
	if err := e.ec.SendTransaction(ctx, tx); err != nil {
		t.Fatalf("send competing tx: %v", err)
	}
	if _, err := bind.WaitMined(ctx, e.ec, tx); err != nil {
		t.Fatalf("competing tx not mined: %v", err)
	}
}

// TestPublishRecoversAfterItsNonceIsTaken (G1): the publisher prepares a
// transaction for nonce N, its send outcome is unknown, and another
// transaction from the same account then mines at nonce N. The prepared
// transaction can never mine. The revision must still reach the chain within a
// few reconcile passes.
func TestPublishRecoversAfterItsNonceIsTaken(t *testing.T) {
	env := newNodeEnv(t)
	wrap := &lostFirstSend{ChainV2: NewChainV2(env.client)}
	s := newFakeSigner(t)
	p, err := NewV2(s, wrap, logr.Discard())
	if err != nil {
		t.Fatalf("NewV2: %v", err)
	}

	rev := desired("api", 0x33, "uid-g1")
	id := mustID(t, rev)
	from := crypto.PubkeyToAddress(mustECDSA(t, env.key).PublicKey)

	// Each pass bounds the receipt wait. A real wait is 90s (publishTimeout);
	// the nonce here cannot mine, so a short wait gives the same answer.
	pass := func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_, err := p.process(ctx, id)
		return err
	}

	nonce, err := env.ec.PendingNonceAt(context.Background(), from)
	if err != nil {
		t.Fatalf("nonce: %v", err)
	}

	// Pass 1: prepared at nonce N, send outcome unknown, nothing broadcast.
	_ = p.Enqueue(rev)
	if err := pass(); err == nil {
		t.Fatal("setup: pass 1 reported success for a transaction that was never broadcast")
	}
	if wrap.prepares != 1 || wrap.sends != 1 {
		t.Fatalf("setup: pass 1 prepares=%d sends=%d, want 1 each", wrap.prepares, wrap.sends)
	}
	if after, _ := env.ec.PendingNonceAt(context.Background(), from); after != nonce {
		t.Fatalf("setup: pass 1 broadcast something: pending nonce %d -> %d", nonce, after)
	}

	// Another transaction takes nonce N.
	env.takeNonce(t, nonce)

	const passes = 3
	var lastErr error
	for i := 0; i < passes; i++ {
		lastErr = pass()
		t.Logf("pass %d: prepares=%d sends=%d err=%v", i+2, wrap.prepares, wrap.sends, lastErr)
		got, err := env.client.LatestAttestation(context.Background(), id)
		if err != nil {
			t.Fatalf("read record: %v", err)
		}
		if got.Exists && got.ConfigHash == p.revisionKey(rev).ConfigHash {
			return
		}
	}
	// Diagnosis only: the adapter drops the transport error, so resend the
	// same bytes through the client once to see what the node says.
	p.mu.Lock()
	held := p.state[id].prepared
	p.mu.Unlock()
	if pp, ok := held.(*chain.PreparedPublish); ok {
		res, err := env.client.Send(context.Background(), pp)
		t.Logf("held tx %s resent directly: outcome=%s cause=%v err=%v", pp.Hash(), res.Outcome, res.Cause, err)
	}
	t.Fatalf("revision not on chain after %d passes once its nonce was taken: prepares=%d sends=%d last err: %v",
		passes, wrap.prepares, wrap.sends, lastErr)
}

func mustECDSA(t *testing.T, priv string) *ecdsa.PrivateKey {
	t.Helper()
	k, err := crypto.HexToECDSA(strings.TrimPrefix(priv, "0x"))
	if err != nil {
		t.Fatalf("parse key: %v", err)
	}
	return k
}
