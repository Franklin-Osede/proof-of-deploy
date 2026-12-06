# Changelog

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
This project is pre-1.0 and makes no compatibility promises.

## [Unreleased]

Hash protocol v2 replaces v1 everywhere. Existing v1 attestations and the v1
contract are not readable by this version.

### Changed
- The operator publishes, and `pod-verify` accepts, **hash protocol v2 only**.
  v2 covers execution and privilege (command, args, init containers, security
  contexts, host namespaces, volumes, ServiceAccount, placement), binds the
  cluster identity and the Deployment's UID into the signed envelope, and is
  recorded in the new `AttestationRegistryV2` contract.
- `CLUSTER_ID` (`--cluster-id`) is required by both the operator and
  `pod-verify`.
- `pod-verify` exit codes: `0` PASS, `1` FAIL, `2` could not decide. A
  recreated Deployment with the same spec now FAILs as an incarnation mismatch.
- A publication counts only once its receipt is mined. A send whose outcome is
  unknown resends the same signed transaction instead of preparing a new one,
  and a superseded revision is abandoned before it is sent.

### Added
- Startup validation. The operator refuses to run unless the RPC reports the
  configured chain id, the address holds the expected registry bytecode, the
  registry's publisher is the operator's account, and the KMS key is a P-256
  signing key. `pod-verify` checks the chain id and the bytecode.
- The publisher checks the on-chain signature before treating a record as
  published.
- `make demo`: a one-command run on throwaway local infrastructure (kind,
  LocalStack for KMS, a Hardhat node) that asserts PASS, then FAIL after a
  privilege escalation with the same image, then PASS after the revert. It runs
  as a CI job.
- Golden vectors for the v2 identity, incarnation and signing digest, checked
  in CI against an independent Python implementation.
- Publisher observability. Prometheus metrics prefixed `pod_publisher_`
  (leader, pending workloads, unresolved transactions, oldest pending age,
  in-flight gate result, last publish and last confirmation times, prepares,
  sends by kind and outcome, wait outcomes, errors by stage, and a
  confirmation-duration histogram), with no per-workload labels. Readiness now
  fails on the leader when a workload has been pending longer than the new
  `--publisher-stall-threshold` (default 15m, 0 disables); liveness is still
  `healthz.Ping`. The publisher's state machine is unchanged: the hooks are
  additions only. Covered by `TestMetricsPublishPath`,
  `TestMetricsResendIsNotAPrepare`, `TestMetricsErrorStages`,
  `TestReconciliationConfirmCountsAsProgress`,
  `TestPendingSinceSurvivesSupersede`, `TestIdleToPendingStartsTimer`,
  `TestDroppedConfirmationRestartsTimer`, `TestReadinessLeaderAware`,
  `TestReadinessStuckWorkloadDespiteProgress`, `TestReadinessRecovers`,
  `TestBlockedGauge`, `TestScrapeDuringProcessing`,
  `TestStallThresholdZeroDisables`, `TestNegativeThresholdRejected`,
  `TestReadinessThresholdBoundary`, `TestStandbyTimeNotCounted`,
  `TestConfirmedWithUnresolvedStaysPending` and
  `TestNoteStateTouchesOnlyObservability`.

### Removed
- The v1 publishing and verification path, the v1 contract, and
  `attest.DeploymentID`. The v1 normalizer and golden vectors remain only to pin
  the weakness that motivated v2.

### Fixed
- A rollback to the last published state was dropped as already published,
  even while a newer revision was desired. If the newer revision's transaction
  has already mined when the rollback is processed, the rollback is now
  republished.
- Rolling back while the newer revision's transaction is still pending no
  longer leaves the newer revision on chain. The publisher keeps every sent
  transaction whose outcome it has not observed, including superseded ones, and
  re-checks them through its own rate-limited retry, without waiting for
  another reconcile, until each one's receipt reports mined or reverted. When
  one lands it reads the chain again and republishes the current revision if
  needed. A revision is never prepared again while an earlier transaction for
  it is unresolved; that transaction is resent instead. No nonce ordering is
  assumed. Covered by `TestRollbackWhileTheNewRevisionIsPending`,
  `TestRollbackRecoversWithoutFurtherEnqueue`, `TestRollbackFlapPublishesOnce`
  and `TestRollbackWithUnresolvedTxDoesNotRepublish`.
- A rollback could stall forever when resending the earlier, still unresolved
  transaction for the same revision failed with "nothing was sent" (for
  example because it had already mined). The publisher returned before reading
  that transaction's receipt, on every pass. A send error now aborts the pass
  only for a transaction's first send; for one already sent, the error is
  logged and its receipt is read as usual, so it settles and recovery
  continues without another reconcile. Covered by
  `TestResendFaultStillReadsTheReceipt`.
- A prepared transaction whose nonce was taken by another transaction from the
  same account was resent on every pass and never replaced, so its revision
  never reached the chain (G1). Waiting on a transaction now first reads the
  account's nonce at the latest block and, only if that is past the
  transaction's nonce, its receipt: with no receipt the outcome is the new
  `OutcomeNonceTaken`; with one, mined or reverted as before. The read runs
  before waiting and again after a wait that timed out. The nonce read is the signing account's. The read and the wait share the
  publish timeout, and the read after a timed-out wait has its own short bound.
  The publisher drops such a transaction and reads the chain again, preparing a
  fresh attempt only if the revision is still desired and needs publishing; a
  superseded one is dropped without preparing anything. Nonce taken also drops any confirmation already recorded for the workload,
  since the transaction that took the nonce was signed by the same account and
  may have written after the read that confirmed; the chain is read again
  before the workload is considered done. A send error
  is still treated as unknown. Assumes no chain reorganisation and one
  consistent RPC endpoint. Covered by `TestPublishRecoversAfterItsNonceIsTaken`,
  `TestWaitReportsNonceTaken`, `TestWaitOwnMinedTxIsNotNonceTaken`,
  `TestNonceTakenStartsAFreshAttempt`, `TestNonceTakenDropsRetainedHandle`, `TestNonceTakenOnMatchingRecordRereads`
  and `TestNonceTakenAfterCachedConfirmationRereads`.
- A confirmation cached from an earlier read was kept after a later read
  showed another revision or no record. If the workload's own transaction then
  reverted, nothing was left unresolved and the publisher stopped on the stale
  confirmation, leaving the other revision (written by another transaction
  signed by the same account) on chain until the Deployment changed. Any successful read that does not show the desired revision with a valid
  signature from our key now drops the confirmation, including a record with
  the right fields and a bad signature, and including the read after an unknown
  outcome, so the chain is read again and the revision republished if
  needed. Nothing else is cleared and nothing is prepared or sent by that step
  alone. Covered by `TestRevertAfterCachedConfirmationRereads` and
  `TestInvalidRecordAfterCachedConfirmationRereads`.
- A superseded transaction still pending when the operator restarted could
  mine after the new process had read and confirmed the older record, leaving
  the newer revision on chain (G11). Nothing tracked it, so nothing read the chain
  again. Each publisher pass now reads our account's nonce at the latest block
  and its pending nonce (`ClientV2.Nonces`) before reading the record. If a
  nonce in that range is held by no sent transaction we track, or the read
  fails, the pass is blocked: it drops any earlier confirmation, sends nothing
  for the first time (resending an attempt already sent is still allowed),
  confirms nothing, and ends in an error, so the workload is retried through the
  rate-limited queue and reads the chain again (a pass superseded by a newer
  revision ends without one, and the newer revision is processed instead). A rollback during a blocked pass
  cannot leave a confirmation behind (`TestRollbackDuringBlockedPassDoesNotConfirm`),
  nor can one from an earlier pass (`TestBlockedPassDropsEarlierConfirmation`),
  and an attempt prepared but never sent is not sent while blocked
  (`TestBlockedPassDoesNotFirstSendPreparedAttempt`). Nonces are compared, not counts, so a
  tracked transaction that is no longer pending cannot hide an untracked one.
  Covered by `TestRestartWithPendingSupersededTx` (against a node),
  `TestNoncesReportsPending`, `TestUntrackedNonce`,
  `TestUntrackedInFlightBlocksPrepare`,
  `TestUntrackedInFlightKeepsConfirmedWorkloadReading`,
  `TestTrackedInFlightDoesNotBlock` and `TestInFlightErrorFailsClosed`.

### Known limitations
- `pod-verify` checks the Deployment's declared configuration. It does not
  confirm that the running Pods have converged to it: it does not read rollout
  status or `paused`.
- Stuck transactions are handled only when their nonce was taken by another
  transaction, and only under two assumptions: no chain reorganisation, and one
  consistent RPC endpoint (a lagging backend that reports "no receipt" for a
  mined transaction leads to a duplicate publication). A transaction evicted
  from the mempool whose nonce is still free stays unknown on purpose: like any
  sent transaction whose outcome stays unknown, including a superseded one, it
  is re-checked at capped backoff until restart and never replaced, and its
  revision is not prepared again while it is unresolved. No fee bumping, no
  handling of insufficient funds.
- The list of unresolved transactions has no cap: a cap would drop a
  transaction whose outcome is unknown. It holds every sent transaction still
  waiting for a receipt: a slow one until it settles, and one that never settles
  (evicted from the mempool with its nonce still free) until restart. A
  transaction whose nonce was taken no longer stays in it. Retained
  transactions are waited on again on every retry, and with the real chain
  adapter a pending one can hold the single publisher worker for up to the publish
  timeout, plus a short nonce check after it.
- The publisher assumes a chain read reflects a write whose receipt was already
  returned. That holds on a single node without a chain reorganisation; a
  load-balanced RPC endpoint can serve a stale read, and a rollback decided on it
  can stay uncorrected until something triggers a fresh check, such as the next
  change to that Deployment.
- The record of unresolved transactions is held in memory only. After a
  restart, transactions of ours are seen only as untracked nonces in one node's
  mempool view: one that node does not hold is not seen. An untracked
  transaction that never mines blocks all publishing until it mines or leaves
  the mempool (no fee bumping). Each pass costs two extra RPC reads. A workload
  that is already idle is not woken by a later untracked transaction, for
  example one from a second writer with the same key.
- Literal environment variable values, referenced ConfigMap and Secret
  contents, and the bytes behind an image tag are not hashed. See the README.

## [v0.1.0-experimental] — 2026-08-31

First tagged release. **Experimental. Testnet only. Not a production
attestation system.**

### What this release is

A reproducible demonstration of how Kubernetes observation, AWS KMS signing and
EVM publication fit together — and, deliberately, of **why a narrow hash surface
produces misleading attestations**.

The whole path runs on a laptop with no AWS account, no testnet and no cost
(LocalStack for KMS, a Hardhat node for the chain). See `docs/local-demo.md`.

### What `PASS` means, exactly

A `PASS` from `pod-verify` asserts three things and nothing else:

1. The Deployment read from the apiserver **right now** normalizes and hashes to
   the value recorded on-chain.
2. The signer fingerprint on-chain matches SHA-256 of the DER public key **the
   verifier was given**.
3. That key's ECDSA signature over the version-bound digest is valid.

### What `PASS` does **not** mean

- It does not prove the running containers execute the bytes the image names.
  `image` is hashed as a **string**, not a resolved digest.
- It does not prove the apiserver's view matches what the nodes run.
- It does not prove the cluster, kubelet, registry or operator was honest.
- It does not prove KMS only ever signed authorized states.
- **Under `v1` it does not prove the workload is not privileged.** See below.
- It carries no freshness bound and no cluster identity.

### Known and demonstrated: the v1 hash surface is unsafe

The operator publishes protocol `v1`, whose surface covers only namespace, name,
labels, replicas, selector, pod template labels, and per container the name,
image string, env var **names** and resources.

`config/samples/demo-deployment-tampered.yaml` is byte-identical to the benign
sample in every hashed field and materially more dangerous in every other:
`privileged: true`, `runAsUser: 0`, `hostPID`, the host root filesystem mounted
at `/host`, a different ServiceAccount, a different command, and an extra init
container. **Both hash identically and both verify as `PASS`.**

This is reproduced end to end in `docs/local-demo.md` and pinned as a regression
test. Every `v1` `PASS` prints a warning saying what it does not cover.

### Added

- Protocol versioning. The version is stored on-chain and bound into the signed
  digest; `pod-verify` refuses versions it does not implement rather than
  falling back, since trying each in turn is a downgrade oracle.
- Golden vectors freezing the v1 wire format, self-checking, with a fixed test
  key pinning the signing rule.
- **Protocol v2**: `NormalizeV2` covers execution and privilege — containers and
  init containers, command/args, env sources, volumes and mounts, security
  contexts, service account, image pull secrets, host namespaces, runtime class
  and placement. The benign and tampered workloads hash **differently** under
  v2. A reflection test fails when an upstream `PodSpec` field is in neither the
  surface nor the documented exclusions.
- `WorkloadIdentityV2` and `EnvelopeV2`: cluster-aware identity with an
  injective encoding, and a signed envelope binding version, identity,
  incarnation and config hash.
- `AttestationRegistryV2`: keyed by cluster-aware identity, records the
  incarnation, and emits a self-sufficient event so a superseded attestation
  stays verifiable.
- `pod-verify --context`, and the cluster named in the `PASS` output.
- CI: formatting, tidiness, build, tests, contract tests, and a check that the
  Go ABI matches the compiled contract.
- `LICENSE`, `--version` on both binaries, a local demo runbook, and
  `docs/adr/0001-hash-protocol-v2.md`.

### Fixed

- The dedup cache outlived the Deployment it described, so a recreated workload
  was silently covered by its predecessor's on-chain record.
- The config hash was not deterministic: `matchExpressions` sorted without a
  tiebreak on values, and quantities canonicalized by format rather than value,
  so `1Gi` and `1073741824` hashed differently. Both produced false `FAIL`s.
- `make` targets rewrote tracked sources via `go fmt`.
- A clean checkout did not build: `go.sum` was absent.

### Not in this release

`v2` is implemented and verifiable but **not wired to the operator**. The
operator still publishes `v1`. Also missing: receipt confirmation (a sent
transaction is treated as published), startup validation of the RPC and
contract, explicit workload selection (the operator attests every Deployment in
the cluster, including its own), and metrics.

### Do not

Use this on mainnet, with real funds, or as evidence that a deployed workload is
safe.

[Unreleased]: https://github.com/Franklin-Osede/proof-of-deploy/compare/v0.1.0-experimental...HEAD
[v0.1.0-experimental]: https://github.com/Franklin-Osede/proof-of-deploy/releases/tag/v0.1.0-experimental
