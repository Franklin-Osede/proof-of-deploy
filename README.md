# proof-of-deploy

A Kubernetes operator that observes `apps/v1` Deployments, hashes a normalized
subset of each converged Deployment's configuration, signs that hash with an AWS
KMS key, and records the signature in a registry contract on an EVM chain. A
companion CLI (`pod-verify`) independently recomputes the hash from a live
cluster and checks it against the on-chain record.

> **Status: demonstration, run locally.** Not production software. It is built
> for a public EVM testnet such as Base Sepolia, but **no testnet run is
> recorded yet**: the evidence in this repository is `make demo`, which runs the
> real operator and verifier against a local Hardhat chain with LocalStack
> standing in for KMS, and passes in CI. Never point it at mainnet, and never
> fund the Ethereum account it uses with real value. The operator publishes and
> the verifier accepts **hash protocol v2 only**. See
> [What PASS means](#what-pass-means) for exactly what a `PASS` claims,
> [Known gaps](#known-gaps) for what is missing, and [SECURITY.md](SECURITY.md)
> before reporting anything.

---

## How it works

```
Kubernetes apiserver
  │  watch (cluster-wide; Deployments are get/list/watch only)
  ▼
DeploymentReconciler.Reconcile
  │  attest only once the rollout has converged
  ▼
attest.NormalizeV2  →  configHash = SHA-256(canonical JSON)
  │  workload identity = (CLUSTER_ID, apps/v1, Deployment, namespace, name)
  ▼
PublisherV2.Enqueue       (in-memory; reconcile returns immediately)
  │
  ├─ read the chain first: already published and signature verifies? → done
  ├─ AWS KMS sign the v2 envelope digest
  │     SHA-256(domain ‖ version ‖ identity ‖ UID ‖ configHash), MessageType=DIGEST
  └─ prepare once → send → wait for the receipt (EOA pays testnet gas)
       ▼
AttestationRegistryV2.latest[workloadId]
       │  configHash, incarnation, signature, signer fingerprint, hash version
       ▼
pod-verify  →  PASS (exit 0) / FAIL (exit 1) / could not decide (exit 2)
```

The reconciler never blocks on signing or chain I/O. It has read-only access to
Deployments and cannot mutate, delay, or back-pressure any of them. That is the
project's one hard invariant. (Leader election does write a Lease and Events in
the operator's own namespace.)

Startup refuses to run unless the RPC reports the configured chain id, the
address holds exactly the expected registry bytecode, the registry's publisher
is the account the operator holds the key for, and the KMS key is a P-256
signing key.

`internal/attest` is the single source of truth for normalization, hashing, and
verification. Both the operator and the CLI import it. Forking that logic breaks
the protocol.

---

## What PASS means

In one sentence: **the selected configuration fields of the live Deployment
match a signed observation of the same Deployment incarnation.**

Concretely, a `PASS` from `pod-verify` asserts:

1. The Deployment read from the apiserver **right now** hashes, under protocol
   v2, to the value in the registry's latest record for this cluster ID and
   namespace/name.
2. The live object has the **same UID** as the one that was signed, so a
   deleted-and-recreated Deployment does not inherit its predecessor's record.
3. The record's signer fingerprint matches the public key **you supplied to the
   verifier**, and that key's signature over the v2 envelope (version, cluster
   ID, kind, namespace, name, UID, config hash) is valid.
4. The contract address runs the expected registry bytecode, on an RPC that
   reports the configured chain id.

A `FAIL` means "not currently attested". That includes tampering, and also a
legitimate change whose rollout has not converged or whose transaction has not
mined yet.

### What PASS does **not** mean

- It does not prove the selected fields are everything that matters. **Literal
  environment variable values are not hashed**, and Kubernetes expands `$(VAR)`
  references into `command` and `args`, so changing a literal value can change
  the program that runs without changing the hash. The contents of referenced
  ConfigMaps and Secrets are not hashed either.
- It does not prove the running containers execute the image bytes the
  Deployment names. `image` is hashed as a **string**, not a resolved digest —
  `repo/app:latest` can point at different bytes tomorrow with no hash change.
- It does not prove the apiserver's view matches what the nodes actually run,
  or what mutating admission webhooks added to the Pods.
- It does not prove the running Pods have converged to the declared
  configuration. The operator attests only converged rollouts, but `pod-verify`
  reads the Deployment's spec and does not check its rollout status or
  `paused`. Whether a paused, partly rolled-out Deployment can show `PASS` while
  Pods from another revision keep running has not been reproduced yet.
- It does not prove the cluster, kubelet, registry, or operator was honest when
  the attestation was produced.
- It does not prove KMS only ever signed authorized states.
- It carries no freshness or ordering bound. The verifier does not check how old
  the record is, and whoever holds the publisher account can re-post an older,
  validly signed record.
- The record is accepted once mined. There is no confirmation depth, so a reorg
  can still remove it.

---

## What is hashed (protocol v2)

v2 answers *"does this workload execute, and is it permitted to do, what was
attested?"* for the fields it covers. A field is in scope when it changes what a
converged Pod can do (code, arguments, credentials, isolation, resource access,
name resolution) or where it may be placed. The full reasoning is in
`docs/adr/0001-hash-protocol-v2.md`; the code is `internal/attest/normalize_v2.go`.

**Hashed**, for both `containers` and `initContainers`, in declared order:
name, image (as a string), command, args, workingDir, env var **names** and
their `valueFrom` sources, `envFrom` sources, ports, imagePullPolicy, resources,
volumeMounts, volumeDevices, securityContext, probes, lifecycle hooks, and the
container-level restartPolicy that makes an init container a sidecar.

At pod level: serviceAccountName, automountServiceAccountToken,
imagePullSecrets, hostNetwork/hostPID/hostIPC/hostUsers, runtimeClassName, pod
securityContext, shareProcessNamespace, volumes, resourceClaims, hostAliases,
DNS policy and config, hostname/subdomain, enableServiceLinks, and placement
(nodeSelector, nodeName, schedulerName, affinity, tolerations, topology spread,
priority class, preemption policy, scheduling gates, OS). Plus namespace, name,
Deployment labels, selector and pod template labels.

`TestV2SurfaceAccountsForEveryField` fails when an upstream `PodSpec` or
`Container` field is neither hashed nor excluded with a stated reason.

**Not hashed, by decision:**
- `replicas`, `strategy`, `paused`, `minReadySeconds`,
  `progressDeadlineSeconds` — delivery and scale, not capability.
- All annotations, all of `status`, and object metadata such as `uid` (the UID
  is bound separately, in the signed envelope). Some pod template annotations,
  such as the legacy AppArmor and seccomp ones, are meant to change a
  container's isolation. What they do on the Kubernetes versions this targets
  has not been checked yet.
- **Literal environment variable values**, so a value pasted inline never
  reaches a public chain. This is a real gap, not just hygiene: see
  [What PASS does not mean](#what-pass-does-not-mean).
- The contents of referenced ConfigMaps and Secrets, and the bytes behind an
  image tag.

### Historical: the v1 surface

v1 hashed only namespace, name, labels, replicas, selector, pod template labels,
and per container the name, image string, env var names and resources. A
workload made privileged, run as root with `hostPID` and the host filesystem
mounted, under a different ServiceAccount and command, hashed **identically**
and verified as `PASS`. `config/samples/demo-deployment-tampered.yaml` is that
workload. It now **fails** under v2. v1 is retired: nothing publishes it, and
`pod-verify` refuses it. Its normalizer and golden vectors are kept only to pin
that weakness (`TestV1WeaknessIsPinned`, `TestV2DetectsTheTamperedWorkload`).

---

## Trust boundary

**The claim this system can support:** *this is the Deployment object as the
apiserver served it, hashed by a subset of its fields, signed by a specific KMS
key, and recorded by a specific authorized EOA.*

**What it cannot support:** any claim about the bytes actually executing, node
integrity, the supply chain, or the honesty of the cluster.

| Actor | Can forge | Cannot forge without another key | Residual risk |
|---|---|---|---|
| Compromised apiserver / cluster admin | any observed object and its apparent convergence | the KMS signature; the on-chain write | the operator faithfully signs a false observation; there is no independent source of truth |
| Compromised node / kubelet | what actually runs — binaries, mounts, traffic | the object the apiserver serves | `PASS` coexists with malicious execution |
| Compromised operator process | arbitrary hashes submitted for signing and publication | extraction of the KMS private key | with `kms:Sign` **and** `ETH_PRIVATE_KEY` it can publish a cryptographically valid attestation of anything |
| Holder of `kms:Sign` | valid P-256 signatures over invented hashes | the on-chain write | can pre-sign; total compromise when combined with the EOA |
| Holder of `ETH_PRIVATE_KEY` | overwrite `latest` with arbitrary bytes | a valid new KMS signature | denial of service and censorship by overwrite; contract is unrecoverable if the key is lost |
| Any third party on the testnet | nothing in `latest` | `onlyPublisher`; the KMS signature | can read metadata and dictionary-attack workload IDs |
| Compromised RPC provider | `getLatest` responses; whether a publish appears to land | a valid signature, if your key is trusted out of band | can serve a stale but validly-signed attestation, or lie about chain id and code; finality is not checked |
| Verifier with the wrong public key | its own root of trust | — | if the key and the RPC endpoint come from the same hostile channel, verification is circular |

Two consequences worth stating plainly:

- **A signature proves control of signing capability, not honesty of origin.**
- **The contract proves an authorized EOA wrote a record, not that anything was
  verified.** It does not check the KMS signature; it does not know the trusted
  public key.

The verifier must obtain the expected public key through a channel it trusts
independently of the chain and the cluster. The on-chain fingerprint confirms
*which* key signed; it cannot tell you that key deserved trust.

### The two keys

They are unrelated and must never be conflated:

| | Purpose | Custody |
|---|---|---|
| **KMS `ECC_NIST_P256` key** | signs the config hash — this is the attestation | private key never leaves KMS |
| **`ETH_PRIVATE_KEY`** | signs transactions and pays gas | throwaway testnet EOA; **not** an attestation key |

The EOA that deploys the contract becomes its **immutable** `publisher`. Rotating
it is impossible: losing or compromising that key means deploying a new contract
and redistributing its address to every consumer.

---

## Failure modes

| Situation | Behavior |
|---|---|
| Rollout in progress | Not attested until converged. The operator never slows the rollout. If it never converges, there is no attestation and no specific alarm. |
| Operator restart | Publisher state is in memory and is lost. On restart the informer relists and every converged Deployment is re-enqueued; the publisher reads the chain first and does not republish a record that already matches and verifies. A transaction still pending at restart is no longer tracked, but the node still reports its nonce as in flight from our account, as long as it is executable in that node's mempool. While it does, the publisher sends nothing for the first time, drops any earlier confirmation and reads the chain again on every retry instead of stopping on a matching record; once it mines, the next read decides, and the current revision is republished if needed (`TestRestartWithPendingSupersededTx`, against a node). This relies on the node's mempool view: see Known gaps. |
| Two replicas, `--leader-elect` | Only the leader publishes. `config/manager/manager.yaml` runs one replica with `--leader-elect` set. |
| Two replicas, no leader election | Both observe, sign, and publish: duplicate gas and nonce contention. The binary defaults to `--leader-elect=false`; safety depends on the entry point. |
| KMS throttled or IAM denied | Retried with 1s–5m backoff, indefinitely. Each failure increments `pod_publisher_operation_errors_total{stage="sign"}`. Once the affected workload has been pending longer than `--publisher-stall-threshold` (default 15m), the leader's readiness fails. Liveness stays green and nothing restarts the pod. See [Observability](#observability). |
| RPC down / tx not mined | A publication counts only once its receipt is mined. A send whose outcome is unknown keeps the same signed transaction and resends those exact bytes; a reverted one is rebuilt. If another transaction takes the prepared transaction's nonce, the chain shows it can never mine: it is dropped and the chain is read again before any fresh attempt (see Known gaps for the assumptions). There is no fee bumping and no confirmation depth. |
| Deployment deleted | No tombstone is written. The on-chain `latest` record persists forever. |
| Deployment recreated, same namespace/name | The new object has a new UID, so the old record no longer matches: `pod-verify` reports an incarnation-mismatch `FAIL` until the new incarnation is attested. |
| Config changed but hash-stable | Changing a literal env value (including one expanded into `command`/`args` via `$(VAR)`), the contents of a referenced ConfigMap or Secret, or what an image tag points at leaves the hash unchanged. `PASS` persists. See [What is hashed](#what-is-hashed-protocol-v2). |
| Secret value rotated | The hash does not change (values are never read). Changing *which* Secret a variable or `envFrom` points at does change it. |
| Image tag moved | Undetectable. The hash covers the tag string, not the digest. |
| Publisher EOA lost | The registry becomes permanently unwritable. No recovery path. |
| Operator attests itself | The watch is cluster-wide and does not exclude the operator's own namespace, so the manager's own Deployment is attested — when it runs in the cluster. |
| Large cluster (thousands of Deployments) | Every converged Deployment costs one KMS call and one transaction. There is no batching, allowlist or quota; `pod_publisher_pending_workloads` shows the backlog. A restart can re-enqueue everything. |

---

## Hash protocol versions

Every attestation records which hash protocol produced it. The version is stored
**on-chain**, next to the config hash, because a verifier recomputes the hash
from the live Deployment and therefore has to know which normalizer to run
before it can produce any bytes to compare. A version living only inside the
hashed payload would be unreachable at exactly the moment it is needed, and
inferring it from the payload's shape would misverify as soon as two versions
became shape-compatible.

The version is also bound into the signed envelope, so altering the stored
version breaks signature verification rather than silently selecting the wrong
normalizer.

`pod-verify` **refuses** versions it does not implement. It never tries each in
turn: falling back would let anyone able to write on-chain steer a verifier onto
a weaker hash surface by relabelling a record.

| Version | Surface | Status |
|---|---|---|
| `v1` | Narrow — see [Historical: the v1 surface](#historical-the-v1-surface). | **retired**: not published, refused by `pod-verify` |
| `v2` | Execution and privilege: containers **and init containers**, command/args, env sources, volumes and mounts, security contexts, service account, image pull secrets, host namespaces, runtime class and placement. | what the operator publishes and `pod-verify` accepts |

v2 answers *"does this workload execute, and is it permitted to do, what was
attested?"* — not *"is this Deployment identical in every declared field"*. It
deliberately does **not** attest capacity, cost, availability or scale;
`replicas` is excluded, because scaling changes no Pod's privileges while an HPA
would churn it on every stabilization.

The benign and tampered demo workloads hash identically under v1 and
**differently under v2**, which is the whole point of the change.

See `docs/adr/0001-hash-protocol-v2.md` and `docs/adr/0002-v2-encoding-and-verifier-contract.md`.

## Golden vectors

`internal/attest/testdata` pins the wire format. For each fixture there is the
input Deployment, the exact canonical JSON bytes and the config hash, under v2
(`canonical_v2.json`, `hashes_v2.txt`) and, as history, under v1. The v2
identity encoding, incarnation, signing preimage and signing digest are pinned
in `testdata/_envelope_v2/reference.txt`, and re-derived in CI by
`reference.py`, an independent implementation written from the documented
layout rather than from the Go code.

A diff in any golden file is a protocol change. Regenerate deliberately:

```sh
go test ./internal/attest -run 'TestGolden|TestV2GoldenVectors|TestEnvelopeGoldenVectors' -update
```

The benign/tampered pair hashes alike under v1 (`TestV1WeaknessIsPinned`) and
differently under v2 (`TestV2DetectsTheTamperedWorkload`).

Writing the v1 fixtures surfaced two determinism defects, both since fixed:
`matchExpressions` sorted with no tiebreak on `values`, so declaration order
leaked into the hash; and quantities were canonicalized by
`resource.Quantity`'s format rather than its value, so `1Gi` and `1073741824`
hashed differently despite being the same number of bytes. Both produced the
mirror image of the weakness above — a false FAIL on a change that means
nothing. They are now regression-tested by
`TestSelectorRequirementOrderIsDeterministic` and
`TestQuantityCanonicalizationIsByValue`.

## Hash versioning

The JSON field order, the JSON tags, and the canonical encoding in
`internal/attest` are a **wire format**. Changing any of them changes every hash
this project has ever produced and silently invalidates every existing
attestation.

Specifically: swapping `json.Marshal` for `MarshalIndent`, reordering a struct
field, renaming a tag, or adding a field is a protocol change, not a
refactor. Any such change to `internal/attest/types_v2.go` needs a new hash version.

Determinism currently rests on struct declaration order, `encoding/json`'s
documented sorting of map keys, and, under v2, declared list order as the apiserver returns it.
Quantities inside resources are canonicalized by value; quantities nested in
embedded upstream types (for example an `emptyDir` size limit) use
`resource.Quantity.String()`. That last one is the least
guarded — its canonical form is decided by an upstream Kubernetes library, not by
this repository. **Golden vectors are the real defense here.** CI installs the
Go version named by the `go` directive in `go.mod` (1.22.0), which is a
precaution, not a guarantee: `go.mod` sets a minimum, not a `toolchain` pin, and
the vectors run in CI only on that one version. See
[Golden vectors](#golden-vectors).

---

## Repository layout

| Path | Purpose |
|---|---|
| `internal/attest` | normalization, hashing, signature verification — the protocol |
| `internal/controller` | the passive Deployment watcher |
| `internal/publisher` | off-reconcile sign-and-publish state machine (`PublisherV2`) |
| `internal/signer` | AWS KMS signing |
| `internal/chain` | v2 registry client (prepare/send/wait) and startup validation |
| `cmd` | the operator (`manager`) |
| `cmd/verify` | the `pod-verify` CLI — deliberately not shipped in the operator image |
| `contracts` | Hardhat project: `contracts/AttestationRegistryV2.sol`, its tests and the deploy script |
| `hack/demo.sh` | the end-to-end demo behind `make demo` |

## Running it locally

No AWS account, no testnet and no cost: LocalStack stands in for KMS and a
Hardhat node for the chain, and neither needs a code change.

**Prerequisites:** a running Docker daemon, `kind`, `kubectl`, the AWS CLI,
`go`, `node` (with npm), `python3` and `curl`.

```sh
make demo
```

It creates a kind cluster, a LocalStack container and a Hardhat node, each named
with a per-run id, and removes them on exit (`DEMO_KEEP=1` leaves them up). It
runs the real operator and the real verifier and asserts on the verifier's exit
codes:

| Step | What happens | Expected |
|---|---|---|
| 1 | the operator attests `demo/api` | `PASS`, exit 0 |
| 2 | the operator is stopped; the container is made privileged with `hostPID`, same image | `FAIL  config hash mismatch`, exit 1 |
| 3 | the change is reverted on the same object (same UID) | `PASS`, exit 0 |

It exits nonzero if any step differs, and prints the operator, chain and
verifier logs when it does. The same command runs as the `End-to-end demo` job
in [`.github/workflows/ci.yml`](.github/workflows/ci.yml). It does not yet cover
an operator restart or a publishing failure.

[`docs/local-demo.md`](docs/local-demo.md) does the same by hand, step by step,
and adds two more cases: a changed image, and a deleted-and-recreated Deployment
that `FAIL`s as an incarnation mismatch.

## Building

```sh
make fmt-check   # fails on a formatting difference; never rewrites sources
make vet
make build       # bin/manager and bin/pod-verify
make test        # all Go unit tests, no cluster required
make contracts-test
```

`make fmt` is the only target that modifies the tree, and nothing depends on it.

## Configuration

The operator reads (flag or environment):

| Variable | Required | Notes |
|---|---|---|
| `KMS_KEY_ID` | yes | key id, ARN, or alias; spec `ECC_NIST_P256`, usage `SIGN_VERIFY` |
| `ETH_RPC_URL` | yes | testnet endpoint. **Never mainnet.** |
| `CONTRACT_ADDRESS` | yes | deployed `AttestationRegistryV2` |
| `CLUSTER_ID` | yes | stable identity of this cluster; part of every workload ID. Choose once, never change, never derive from the kubeconfig context. `pod-verify --cluster-id` must use the same value. |
| `ETH_PRIVATE_KEY` | yes | throwaway testnet gas key; must be the account that deployed the contract |
| `CHAIN_ID` | no | defaults to `84532` (Base Sepolia). An unparseable value silently falls back to the default. |

AWS credentials should come from IRSA or an instance profile, never a static
secret in the manifest. `config/manager/manager.yaml` expects a Secret named
`proof-of-deploy-config`, which is **not** in this repository and must be created
out of band.

---

## Observability

The publisher exports Prometheus metrics on the manager's metrics endpoint
(`--metrics-bind-address`, default `:8080`) and drives the readiness probe.
Metrics carry no per-workload labels.

A workload is **settled** when the revision it wants is confirmed on chain and
no transaction it sent is unresolved; the publisher then does no more work for
it. It is **pending** when a revision has been desired and it is not settled.
A workload confirmed by a read while one of its sent transactions is still
unresolved is pending.

| Metric | Type | Meaning |
|---|---|---|
| `pod_publisher_is_leader` | gauge | 1 once this instance has started publishing (it was elected leader, or runs without leader election), else 0. |
| `pod_publisher_pending_workloads` | gauge | Pending workloads, at scrape time. |
| `pod_publisher_unresolved_transactions` | gauge | Transactions recorded as sent whose own outcome has not been seen, across all workloads, including those for superseded revisions. A transaction is recorded just before its first send and removed again if that send reports nothing was sent. |
| `pod_publisher_oldest_pending_seconds` | gauge | Longest time any workload has been pending, counted from the later of when it became pending and when this instance became leader. 0 if none. |
| `pod_publisher_blocked` | gauge | 1 if the most recent in-flight check found a transaction of ours that nothing tracks, or could not read the nonces; else 0. 0 before the first check. |
| `pod_publisher_last_publish_timestamp_seconds` | gauge | Unix time when a wait on one of our transactions last reported mined success (send path or re-check, any revision). 0 if never. |
| `pod_publisher_last_confirmation_timestamp_seconds` | gauge | Unix time when the revision still desired was last confirmed, by its receipt or by a matching chain read. 0 if never. |
| `pod_publisher_prepares_total` | counter | Transactions prepared. Reusing the prepared transaction on a retry is not counted. |
| `pod_publisher_sends_total{kind,outcome}` | counter | Send calls. `kind` is `first` when the transaction was not already recorded as sent, else `resend` (a first send that failed with nothing sent is `first` again on the retry); `outcome` is `accepted`, `unknown` or `error`. |
| `pod_publisher_wait_outcomes_total{outcome}` | counter | Wait calls, including re-checks of earlier transactions: `mined`, `reverted`, `nonce_taken`, `unknown`, or `error` when the call itself failed. |
| `pod_publisher_operation_errors_total{stage}` | counter | Errors returned by `sign` (KMS), `latest` (either chain read), `inflight`, `prepare`, `send`, `wait`. |
| `pod_publisher_confirmation_duration_seconds` | histogram | One observation each time a workload goes from pending to settled: how long it was pending (as leader). Buckets 1s to 1h. |

A newer revision does not restart a workload's pending clock; the clock stops
only when the workload settles. Retries add to the counters and do not touch
the clock.

**Readiness.** `/readyz` fails when this instance is the leader and some
workload has been pending for longer than `--publisher-stall-threshold`
(default `15m`; exactly the threshold is still ready; `0` disables the check; a
negative value is rejected at startup). A standby is always ready, and time
pending before an instance became leader is not counted. The check reads only
in-memory state.

Not ready means some workload has not settled for the threshold. That can be a
fault (KMS, RPC, a stuck or untracked transaction) or a Deployment that keeps
changing faster than it can be published (churn); the probe cannot tell which.
Rising error counters or `blocked` are aggregate clues, not a diagnosis: they
carry no workload label, `blocked` reflects only the most recent check (and is
also 1, as expected, while a transaction left pending by a restart clears), and
neither rules churn out. Most publisher log lines name the Deployment; when the
first chain read of a pass fails, the generic retry line reports the error
without it.

**Liveness** stays `healthz.Ping` on purpose: restarting loses the publisher's
in-memory state and fixes none of what readiness reports.

Counters reset on restart, and time pending before a restart is lost: the
re-enqueued workloads start their clocks again. No dashboards or alert rules
ship with this repository.

---

## Known gaps

Verify against the code before relying on this list.

- **No testnet run is recorded.** Everything demonstrated so far ran on a local
  Hardhat chain.
- **The end-to-end demo covers the happy path and one tamper.** `make demo`
  does not yet cover an operator restart or any publishing failure.
- **Literal env values are not hashed** (see
  [What PASS does not mean](#what-pass-does-not-mean)).
- **No freshness or ordering.** Whoever holds the publisher account can re-post
  an older, validly signed record.
- **Stuck transactions.** Fixed for one case only: a prepared transaction whose
  nonce was taken by another transaction from the same account (reproduced
  against a node by `TestPublishRecoversAfterItsNonceIsTaken`). When the
  account's nonce at the latest block is past the transaction's nonce and the
  transaction has no receipt, it can never mine: the publisher drops it, forgets any confirmation it held
  for the workload (whatever took the nonce was signed by the same account), and
  reads the chain again; it
  prepares a fresh attempt only if the revision is still desired and the record
  still needs publishing, and that attempt can lose its nonce in the same way. A
  superseded transaction is just dropped. The nonce checked is the one of the
  account that signed the transaction. A send error is never taken as evidence of
  this; only that chain read is. This assumes no chain reorganisation and one
  consistent RPC endpoint: a lagging backend that reports "no receipt" for a
  transaction that did mine leads to a duplicate publication. Still unknown on
  purpose: a transaction evicted from the mempool whose nonce is still free.
  It is re-checked at capped backoff until restart and never replaced, and
  neither is any other sent transaction whose outcome stays unknown, including a
  superseded one: its revision is not prepared again while it is unresolved.
  The order of the two reads (nonce first, then receipt) is what keeps one of
  our own transactions from looking dead; it is stated in the code, but no test
  can show it failing without a block landing between the two reads. There is no
  fee bumping, no handling of insufficient funds, and no confirmation depth.
- **The list of unresolved transactions has no cap.** A cap would drop a
  transaction whose outcome is unknown. It holds every sent transaction still
  waiting for a receipt: a slow one until it settles, and one that never settles
  (evicted from the mempool with its nonce still free) until restart. A
  transaction whose nonce was taken no longer stays in it. Retained
  transactions are waited on again on every retry, and with the real chain
  adapter a pending one can hold the single publisher worker for up to the publish
  timeout, plus a short nonce check after it.
- **Untracked transactions are seen only through one node's nonces, and only
  by workloads still being processed.** Every publisher pass reads our account's
  nonce at the latest block and its pending nonce. Any nonce in that range that
  no sent transaction of ours holds is a transaction we do not track (left over
  from a restart, or from a second writer with the same key). While one is in
  flight, nothing is sent for the first time (an attempt already sent may be
  resent), any earlier confirmation is dropped, and a matching record does not
  end the work: the pass ends in an error and the workload is retried through
  the rate-limited queue, reading the chain again (unless a newer revision
  arrived, which is then processed instead). A failed nonce read counts
  the same way. Covered by `TestUntrackedNonce`, `TestUntrackedInFlightBlocksPrepare`,
  `TestUntrackedInFlightKeepsConfirmedWorkloadReading`,
  `TestTrackedInFlightDoesNotBlock`, `TestInFlightErrorFailsClosed`,
  `TestRollbackDuringBlockedPassDoesNotConfirm`,
  `TestBlockedPassDropsEarlierConfirmation`,
  `TestBlockedPassDoesNotFirstSendPreparedAttempt` and
  `TestNoncesReportsPending`. What remains: an untracked transaction that never
  mines blocks all publishing until it mines or leaves the mempool, and there is
  no fee bumping. The pending nonce is one node's mempool view and counts only executable
  transactions: one queued behind a nonce gap, or held only by another node, is
  not seen. Each pass costs two extra RPC reads. A
  workload that is already idle is not woken by a later untracked transaction,
  so a second writer's write to an idle workload's record goes unseen until the
  Deployment changes or the operator restarts. A restart re-enqueues every
  workload, which is what covers a transaction left pending at restart.
- **Chain reads are assumed to be up to date.** After a receipt is returned,
  the publisher assumes the next read of the record reflects it. That holds on a
  single node without a chain reorganisation. A load-balanced RPC endpoint can
  serve a stale read, and a rollback decided on it can stay uncorrected until
  something triggers a fresh check, such as the next change to that Deployment.
- **`pod-verify` checks declared configuration, not convergence.** It does not
  read rollout status or `paused` (see
  [What PASS does not mean](#what-pass-does-not-mean)).
- **Pending transactions are not remembered across a restart.** The
  publisher sees them only as untracked nonces at the node (see above). While
  the node reports one, nothing is sent for the first time and every
  re-enqueued workload is retried and reads the chain again, so a superseded transaction that mines after a
  restart is corrected (`TestRestartWithPendingSupersededTx`). A transaction
  the node does not hold (evicted, or sent through another node) is not seen by
  this check.
- **A failing pipeline is reported, not diagnosed.** The leader's readiness
  fails once a workload has been pending longer than
  `--publisher-stall-threshold`, and `pod_publisher_*` metrics count errors by
  stage (see [Observability](#observability)). Readiness cannot tell a fault
  from a Deployment that keeps changing, names no workload, and loses pending
  time across a restart. No dashboard or alert rules ship, and liveness stays
  `healthz.Ping`.
- **Every Deployment in the cluster is attested**, including the operator's own
  when it runs in-cluster. There is no opt-in or namespace selection.
- **The KMS key cannot be rotated** without every existing record failing
  verification; the verifier accepts one key.
- `image` is a tag string, not a resolved digest, and the verifier does not
  warn about mutable tags yet (ADR 0001, Decision 4).
- No manifest mode, and no PARTIAL result (ADR 0002, Decision 3).
- Hardhat falls back to a live public RPC when `RPC_URL` is unset.

`docs/adr/0001-hash-protocol-v2.md` and `docs/adr/0002-v2-encoding-and-verifier-contract.md`
record the protocol design. ADR 0002 was amended during implementation, and
each amendment is marked where it appears. [CHANGELOG.md](CHANGELOG.md) lists
what changed since the last release.

## License

Apache License 2.0. See [LICENSE](LICENSE).
