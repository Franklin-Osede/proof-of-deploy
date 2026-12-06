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
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
)

// Observability for PublisherV2. Nothing here feeds back into the state
// machine: the hooks in publisher_v2.go only report what already happened.
//
// A workload is SETTLED when the publisher would skip it (confirmed for the
// desired revision, nothing sent unresolved) and PENDING when a revision has
// been desired and it is not settled. pendingSince records when it last became
// pending; readiness fails, on the leader, once some workload has been pending
// for longer than the threshold.

const metricsPrefix = "pod_publisher_"

// Stages for operation_errors_total.
const (
	stageSign     = "sign"
	stageLatest   = "latest"
	stageInFlight = "inflight"
	stagePrepare  = "prepare"
	stageSend     = "send"
	stageWait     = "wait"
)

// confirmationBuckets are seconds, from a fast publish to an hour-long stall.
var confirmationBuckets = []float64{1, 5, 15, 30, 60, 120, 300, 600, 1800, 3600}

// observability holds the leader flag and the per-instance metrics.
//
// leader and leaderSince are guarded by PublisherV2.mu. The Prometheus types
// synchronise themselves, so they may be updated with or without mu held.
type observability struct {
	leader      bool
	leaderSince time.Time

	blocked          prometheus.Gauge
	lastPublish      prometheus.Gauge
	lastConfirmation prometheus.Gauge
	prepares         prometheus.Counter
	sends            *prometheus.CounterVec
	waits            *prometheus.CounterVec
	opErrors         *prometheus.CounterVec
	confirmDuration  prometheus.Histogram
}

func newObservability() *observability {
	o := &observability{
		blocked: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: metricsPrefix + "blocked",
			Help: "1 if the most recent in-flight gate check found an untracked transaction of ours or could not read the nonces, else 0.",
		}),
		lastPublish: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: metricsPrefix + "last_publish_timestamp_seconds",
			Help: "Unix time when a Wait on one of our transactions last reported mined success (0 if never).",
		}),
		lastConfirmation: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: metricsPrefix + "last_confirmation_timestamp_seconds",
			Help: "Unix time when a revision still desired was last confirmed, by receipt or chain read (0 if never).",
		}),
		prepares: prometheus.NewCounter(prometheus.CounterOpts{
			Name: metricsPrefix + "prepares_total",
			Help: "Transactions prepared (signed with a fresh nonce). Reusing a prepared transaction is not counted.",
		}),
		sends: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: metricsPrefix + "sends_total",
			Help: "Send calls by kind (first|resend) and outcome (accepted|unknown|error).",
		}, []string{"kind", "outcome"}),
		waits: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: metricsPrefix + "wait_outcomes_total",
			Help: "Wait calls, including re-checks, by outcome (mined|reverted|nonce_taken|unknown|error).",
		}, []string{"outcome"}),
		opErrors: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: metricsPrefix + "operation_errors_total",
			Help: "Errors returned by signer and chain calls, by stage (sign|latest|inflight|prepare|send|wait).",
		}, []string{"stage"}),
		confirmDuration: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name:    metricsPrefix + "confirmation_duration_seconds",
			Help:    "Time a workload was pending (as leader) before it settled.",
			Buckets: confirmationBuckets,
		}),
	}
	// Create every series up front so a rate over a missing series is never
	// mistaken for zero activity.
	for _, k := range []string{"first", "resend"} {
		for _, out := range []string{"accepted", "unknown", "error"} {
			o.sends.WithLabelValues(k, out)
		}
	}
	for _, out := range []string{"mined", "reverted", "nonce_taken", "unknown", "error"} {
		o.waits.WithLabelValues(out)
	}
	for _, s := range []string{stageSign, stageLatest, stageInFlight, stagePrepare, stageSend, stageWait} {
		o.opErrors.WithLabelValues(s)
	}
	return o
}

// becomeLeader records that this instance now publishes. Start calls it first;
// controller-runtime calls Start only on the elected leader (or immediately
// without leader election). Time pending before this moment is not counted.
func (p *PublisherV2) becomeLeader() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.obs.leader = true
	p.obs.leaderSince = p.now()
}

// settled is exactly the condition under which snapshot skips a workload.
func settled(st *workloadState) bool {
	return st.confirmed != nil && *st.confirmed == st.key && len(st.sent) == 0
}

// pending reports whether a revision has been desired and is not settled.
func pending(st *workloadState) bool {
	return st.seq > 0 && !settled(st)
}

// nextPendingSince keeps the first moment a workload became pending, starts it
// when it becomes pending, and clears it once it is not.
func nextPendingSince(pending bool, since, now time.Time) time.Time {
	if !pending {
		return time.Time{}
	}
	if since.IsZero() {
		return now
	}
	return since
}

// pendingAge is how long a workload has been pending while this instance was
// leader: now - max(since, leaderSince). Zero if it is not pending; never
// negative.
func pendingAge(since, leaderSince, now time.Time) time.Duration {
	if since.IsZero() {
		return 0
	}
	start := since
	if leaderSince.After(start) {
		start = leaderSince
	}
	if d := now.Sub(start); d > 0 {
		return d
	}
	return 0
}

// readinessError fails only the leader, and only once the oldest pending
// workload has been pending for strictly longer than threshold. A zero
// threshold disables the check.
func readinessError(leader bool, oldest, threshold time.Duration) error {
	if leader && threshold > 0 && oldest > threshold {
		return fmt.Errorf("publisher: a workload has been pending for %s, longer than the stall threshold %s", oldest, threshold)
	}
	return nil
}

// noteState updates pendingSince for one workload after a mutation. The caller
// holds p.mu. It takes no lock, calls nothing outside this process, and writes
// no workloadState field other than pendingSince. On the transition from
// pending to settled it observes confirmation_duration_seconds.
func (p *PublisherV2) noteState(id [32]byte) {
	st, ok := p.state[id]
	if !ok {
		return
	}
	now := p.now()
	old := st.pendingSince
	isPending := pending(st)
	st.pendingSince = nextPendingSince(isPending, old, now)
	if !old.IsZero() && settled(st) {
		p.obs.confirmDuration.Observe(pendingAge(old, p.obs.leaderSince, now).Seconds())
	}
}

// oldestPendingLocked returns the largest pendingAge over pending workloads,
// the pending count and the number of unresolved sent transactions. The caller
// holds p.mu.
func (p *PublisherV2) oldestPendingLocked(now time.Time) (oldest time.Duration, pendingN, unresolved int) {
	for _, st := range p.state {
		unresolved += len(st.sent)
		if !pending(st) {
			continue
		}
		pendingN++
		if a := pendingAge(st.pendingSince, p.obs.leaderSince, now); a > oldest {
			oldest = a
		}
	}
	return oldest, pendingN, unresolved
}

// countStageError counts err, if any, against stage.
func (p *PublisherV2) countStageError(stage string, err error) {
	if err != nil {
		p.obs.opErrors.WithLabelValues(stage).Inc()
	}
}

// observeBlocked records the result of an in-flight gate check.
func (p *PublisherV2) observeBlocked(blocked bool) {
	v := 0.0
	if blocked {
		v = 1
	}
	p.obs.blocked.Set(v)
}

// observeSend counts one Send call. fresh is markSent's report that this was
// the transaction's first send.
func (p *PublisherV2) observeSend(fresh bool, out SendOutcome, err error) {
	kind := "resend"
	if fresh {
		kind = "first"
	}
	outcome := "unknown"
	switch {
	case err != nil:
		outcome = "error"
	case out == SendAccepted:
		outcome = "accepted"
	}
	p.obs.sends.WithLabelValues(kind, outcome).Inc()
	p.countStageError(stageSend, err)
}

// observeWait counts one Wait call and stamps last_publish on mined success.
func (p *PublisherV2) observeWait(out WaitOutcome, err error) {
	label := "unknown"
	switch {
	case err != nil:
		label = "error"
	case out == WaitMinedSuccess:
		label = "mined"
		p.obs.lastPublish.Set(unixSeconds(p.now()))
	case out == WaitReverted:
		label = "reverted"
	case out == WaitNonceTaken:
		label = "nonce_taken"
	}
	p.obs.waits.WithLabelValues(label).Inc()
	p.countStageError(stageWait, err)
}

// noteConfirmedCurrent stamps last_confirmation. confirm calls it, under p.mu,
// only when it confirmed the revision still desired.
func (p *PublisherV2) noteConfirmedCurrent() {
	p.obs.lastConfirmation.Set(unixSeconds(p.now()))
}

func unixSeconds(t time.Time) float64 {
	return float64(t.UnixNano()) / 1e9
}

// stateCollector derives gauges from the publisher's state at scrape time.
type stateCollector struct {
	p          *PublisherV2
	isLeader   *prometheus.Desc
	pendingN   *prometheus.Desc
	unresolved *prometheus.Desc
	oldest     *prometheus.Desc
}

func newStateCollector(p *PublisherV2) *stateCollector {
	return &stateCollector{
		p: p,
		isLeader: prometheus.NewDesc(metricsPrefix+"is_leader",
			"1 once this instance has become the publishing leader, else 0.", nil, nil),
		pendingN: prometheus.NewDesc(metricsPrefix+"pending_workloads",
			"Workloads with a desired revision that is not settled (confirmed with nothing sent unresolved).", nil, nil),
		unresolved: prometheus.NewDesc(metricsPrefix+"unresolved_transactions",
			"Sent transactions whose own outcome has not been observed, across all workloads.", nil, nil),
		oldest: prometheus.NewDesc(metricsPrefix+"oldest_pending_seconds",
			"Longest time any workload has been pending while this instance was leader (0 if none).", nil, nil),
	}
}

func (c *stateCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.isLeader
	ch <- c.pendingN
	ch <- c.unresolved
	ch <- c.oldest
}

// Collect copies under p.mu and sends only after releasing it, so a slow
// scraper can never hold the publisher's lock.
func (c *stateCollector) Collect(ch chan<- prometheus.Metric) {
	p := c.p
	p.mu.Lock()
	leader := p.obs.leader
	oldest, pendingN, unresolved := p.oldestPendingLocked(p.now())
	p.mu.Unlock()

	l := 0.0
	if leader {
		l = 1
	}
	ch <- prometheus.MustNewConstMetric(c.isLeader, prometheus.GaugeValue, l)
	ch <- prometheus.MustNewConstMetric(c.pendingN, prometheus.GaugeValue, float64(pendingN))
	ch <- prometheus.MustNewConstMetric(c.unresolved, prometheus.GaugeValue, float64(unresolved))
	ch <- prometheus.MustNewConstMetric(c.oldest, prometheus.GaugeValue, oldest.Seconds())
}

// RegisterMetrics registers this publisher's metrics with r.
func (p *PublisherV2) RegisterMetrics(r prometheus.Registerer) error {
	for _, c := range []prometheus.Collector{
		newStateCollector(p),
		p.obs.blocked,
		p.obs.lastPublish,
		p.obs.lastConfirmation,
		p.obs.prepares,
		p.obs.sends,
		p.obs.waits,
		p.obs.opErrors,
		p.obs.confirmDuration,
	} {
		if err := r.Register(c); err != nil {
			return fmt.Errorf("publisher: registering metrics: %w", err)
		}
	}
	return nil
}

// NewReadyCheck returns a readiness checker that fails while this instance is
// the leader and some workload has been pending for longer than threshold. A
// zero threshold disables it; a negative one is rejected. The checker reads
// only in-memory state under p.mu: no chain, signer or queue call.
func (p *PublisherV2) NewReadyCheck(threshold time.Duration) (healthz.Checker, error) {
	if threshold < 0 {
		return nil, errors.New("publisher: stall threshold must not be negative")
	}
	return func(_ *http.Request) error {
		p.mu.Lock()
		leader := p.obs.leader
		oldest, _, _ := p.oldestPendingLocked(p.now())
		p.mu.Unlock()
		return readinessError(leader, oldest, threshold)
	}, nil
}
