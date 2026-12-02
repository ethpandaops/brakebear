//go:build linux

package observation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"reflect"
	"sort"
	"sync"
	"time"

	"github.com/docker/docker/client"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/sirupsen/logrus"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

type Runner struct {
	discoverSnapshot func(context.Context) (*snapshot, error)
	cfg              Config
	clock            *Clock
	process          string
	health           *Health
	exporter         *Exporter
	docker           *client.Client
	cancel           context.CancelFunc
	done             chan struct{}
	log              logrus.FieldLogger
	warnings         warningLimiter
	metrics          *http.Server
	seq              int64
}

func Start(ctx context.Context, cfg Config, log logrus.FieldLogger) (*Runner, error) {
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("Start: %w", err)
	}
	if !cfg.Enabled {
		return nil, nil //nolint:nilnil // Disabled observation creates no runner.
	}
	transport, err := NewTransport()
	if err != nil {
		return nil, fmt.Errorf("Start: %w", err)
	}
	h := NewHealth()
	exporter, err := NewExporter(cfg.HostID, transport, h)
	if err != nil {
		_ = transport.Close()
		return nil, fmt.Errorf("Start: %w", err)
	}
	cli, err := client.NewClientWithOpts(client.FromEnv, client.WithAPIVersionNegotiation())
	if err != nil {
		_ = transport.Close()
		return nil, fmt.Errorf("Start: %w", err)
	}
	r := &Runner{
		cfg:      cfg,
		clock:    NewClock(),
		process:  uuidString(),
		health:   h,
		exporter: exporter,
		docker:   cli,
		done:     make(chan struct{}),
		log:      log,
	}
	runCtx, cancel := context.WithCancel(ctx)
	r.cancel = cancel
	if cfg.MetricsAddress == "" {
		cfg.MetricsAddress = "127.0.0.1:9106"
	}
	if cfg.MetricsAddress != "" {
		listener, e := (&net.ListenConfig{}).Listen(ctx, "tcp", cfg.MetricsAddress)
		if e != nil {
			cancel()
			_ = cli.Close()
			_ = transport.Close()
			return nil, fmt.Errorf("Start: %w", e)
		}
		mux := http.NewServeMux()
		mux.Handle("/metrics", promhttp.HandlerFor(h.Registry, promhttp.HandlerOpts{}))
		r.metrics = &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
		go r.guarded("metrics", func() {
			if e := r.metrics.Serve(listener); e != nil && !errors.Is(e, http.ErrServerClosed) {
				log.WithError(e).Warn("Observation metrics stopped")
			}
		})
	}
	h.Enabled.Set(1)
	h.Running.Set(1)
	exporter.log = log
	exporter.onFailure = func() { r.fail("exporter") }
	exporter.Start() //nolint:contextcheck // Exporter has its own bounded shutdown-flush context.
	go r.guarded("sampler", func() { r.run(runCtx) })
	return r, nil
}

func (r *Runner) Stop() {
	if r == nil {
		return
	}
	r.cancel()
	<-r.done
	r.exporter.Stop()
	_ = r.docker.Close()
	if r.metrics != nil {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = r.metrics.Shutdown(ctx)
	}
	r.health.Enabled.Set(0)
	r.health.Running.Set(0)
}

func (r *Runner) event(name, cid string, data any, point Point) Event {
	e := Event{
		SchemaVersion:   "eth.telemetry/0.3",
		EventName:       name,
		NodeID:          "infra/" + r.cfg.HostID,
		ServiceName:     wireBrakebearObserver,
		ProcessID:       r.process,
		EventSeq:        r.seq,
		ContextID:       cid,
		TimestampUnixNS: point.UnixNS,
		Mode:            "production",
		Data:            data,
	}
	r.seq++
	return e
}

//nolint:gocognit,gocyclo,cyclop,funlen // Keep the bounded wire/lifecycle transition and its failure paths together.
func (r *Runner) run(ctx context.Context) {
	defer close(r.done)
	var current *snapshot
	var contextEvent Event
	var window *windowBuffer
	var nextDiscovery, lastDiscovery int64
	retryDelay := WindowNS
	previousID := ""
	defer func() {
		if current != nil {
			if window != nil {
				r.flush(window, current, contextEvent, r.clock.Mono(), r.clock.Point())
			}
			current.Close()
		}
	}()
	for ctx.Err() == nil {
		now := r.clock.Mono()
		if now >= nextDiscovery {
			discoverCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			discoverFn := r.discoverSnapshot
			if discoverFn == nil {
				discoverFn = func(c context.Context) (*snapshot, error) { return discover(c, r.cfg, r.clock, r.process, r.docker) }
			}
			s, err := discoverFn(discoverCtx)
			cancel()
			lastDiscovery = r.clock.Mono()
			if err != nil {
				r.health.Reconcile.WithLabelValues("error").Inc()
				// Failed inventory refresh cannot establish continued service ownership.
				if current != nil {
					for _, nr := range current.readers {
						nr.invalid = true
					}
				}
				r.warnings.warn(r.log, "Observation discovery unavailable", err)
				nextDiscovery = lastDiscovery + retryDelay
				retryDelay = min(retryDelay*2, 30*WindowNS)
			} else {
				unchanged := reconcileSnapshot(current, s)
				if unchanged {
					s.Close()
				} else {
					if current != nil {
						if window != nil {
							r.flush(window, current, contextEvent, now, r.clock.Point())
							window = nil
						}
						current.Close()
					}
					if previousID != "" {
						s.data.PreviousContextID = previousID
						for i := range s.data.Sources {
							s.data.Sources[i].ContinuityReason = "read_gap_uncertain"
						}
					}
					cid := uuidString()
					contextEvent = r.event(ContextEvent, cid, s.data, s.data.ObservedAt)
					// Export pressure must not stop discovery or kernel sampling. Samples
					// retain this context and reannounce it when the exporter recovers.
					r.exporter.Enqueue(contextEvent, contextEvent)
					previousID, current = cid, s
					if r.cfg.ContextOutput != "" {
						raw, e := json.MarshalIndent(contextEvent, "", "  ")
						if e == nil {
							e = os.WriteFile(r.cfg.ContextOutput, append(raw, '\n'), 0o600)
						}
						if e != nil {
							r.warnings.warn(r.log, "Observation diagnostic context could not be written", e)
						}
					}
				}
				nextDiscovery = lastDiscovery + 30*WindowNS
				r.health.Active.Set(float64(len(current.data.Sources)))
				r.health.Excluded.Set(float64(current.data.Coverage.ExcludedSources))
				if current.data.Coverage.ExcludedSources > 0 {
					r.warnings.warn(r.log, "Observation selection truncated; narrow configured interfaces/services",
						fmt.Errorf("%d excluded sources", current.data.Coverage.ExcludedSources))
				}
				r.health.LastReconcile.Set(float64(time.Now().Unix()))
				result := "ok"
				if current.data.Coverage.NamespaceDiscovery != wireComplete {
					result = wirePartial
				}
				r.health.Reconcile.WithLabelValues(result).Inc()
			}
		}
		if current == nil {
			if !sleep(ctx, time.Duration(nextDiscovery-r.clock.Mono())) {
				return
			}
			continue
		}
		// Tick alignment is monotonic process origin, not ticker-creation time.
		next := (r.clock.Mono()/TickNS + 1) * TickNS
		if !sleep(ctx, time.Duration(next-r.clock.Mono())) {
			return
		}
		start := r.clock.Point()
		w := parseNS(start.MonoNS) / WindowNS
		if window != nil && window.seq != w {
			r.flush(window, current, contextEvent, window.seq*WindowNS+WindowNS, start)
			if w > window.seq+1 {
				r.health.Missed.WithLabelValues(wireSamplerLate).Add(float64((w - window.seq - 1) * 10 * int64(len(current.data.Sources))))
			}
			window = nil
		}
		if window == nil {
			window = &windowBuffer{seq: w, start: start, observations: []Observation{}}
		}
		reads, changed := r.poll(ctx, current)
		for _, o := range reads {
			// Workers that missed the requested tick do not create catch-up reads.
			if parseNS(o.ReadStartMonoNS)/WindowNS != window.seq {
				continue
			}
			window.observations = append(window.observations, o)
		}
		if changed {
			r.warnings.warn(r.log, "Observation sources invalidated; rediscovery is rate-limited", nil)
			r.health.Breaks.WithLabelValues(wireOther).Inc()
			// Coalesce repeated notifications and exponentially back off churn.
			if nextDiscovery == lastDiscovery+30*WindowNS {
				nextDiscovery = max(r.clock.Mono(), lastDiscovery+retryDelay)
				retryDelay = min(retryDelay*2, 30*WindowNS)
			}
		} else if r.clock.Mono()-lastDiscovery >= 30*WindowNS {
			retryDelay = WindowNS
		}
	}
}

func sleep(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

type namespaceResult struct {
	observations []Observation
	changed      bool
}

//nolint:gocognit,gocyclo,cyclop,funlen // Keep the bounded wire/lifecycle transition and its failure paths together.
func (r *Runner) poll(ctx context.Context, s *snapshot) ([]Observation, bool) {
	requestedTick := r.clock.Mono() / TickNS
	results := make(chan namespaceResult, len(s.readers))
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for _, reader := range s.readers {
		wg.Add(1)
		go func(nr *namespaceReader) {
			defer wg.Done()
			defer r.recoverWorker("namespace reader")
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()
			if r.clock.Mono()/TickNS != requestedTick {
				return
			}
			start := r.clock.Mono()
			changed, monitorErr := nr.reader.Changed()
			changed = changed || nr.invalid
			var objects []kernelObject
			var err error
			if !changed && monitorErr == nil {
				objects, err = nr.reader.Read(time.Now().Add(100 * time.Millisecond))
			}
			after, afterErr := nr.reader.Changed()
			changed = changed || after || monitorErr != nil || afterErr != nil
			end := r.clock.Mono()
			result := namespaceResult{observations: []Observation{}, changed: changed}
			status := "ok"
			if err != nil {
				status = wireReadError
				if errors.Is(err, nl.ErrDumpInterrupted) {
					status = "partial_dump"
				}
				if errors.Is(err, unix.EAGAIN) {
					status = "timeout"
				}
				nr.readFailures++
				// A single delayed/interrupted dump is not a topology change.
				// Reopen after persistent failures, at the bounded discovery cadence.
				if nr.readFailures >= 3 {
					result.changed = true
				}
			} else {
				nr.readFailures = 0
			}
			if changed {
				status = wireSourceUnavailable
			}
			byKey := map[string]kernelObject{}
			for _, object := range objects {
				byKey[object.key] = object
			}
			for _, src := range s.data.Sources {
				key, belongs := nr.sourceKeys[src.ID]
				if !belongs {
					continue
				}
				o := Observation{
					SourceID:        src.ID,
					PollSeq:         start / TickNS,
					ReadStartMonoNS: ns(start),
					ReadEndMonoNS:   ns(end),
					Status:          status,
					Values:          []Value{},
				}
				current, exists := byKey[key]
				old := nr.objects[key]
				if status == "ok" &&
					(!exists || current.options != old.options || current.tcKind != old.tcKind ||
						current.name != old.name || !reflect.DeepEqual(sourceMetrics(current), src.Metrics)) {
					o.Status = wireSourceUnavailable
					result.changed = true
				}
				if o.Status == "ok" {
					for _, m := range src.Metrics {
						if m.Kind == wireCounter && m.Availability == wireAvailable &&
							current.values[m.Name].value < old.values[m.Name].value {
							o.Status = wireSourceUnavailable
							result.changed = true
							r.health.Breaks.WithLabelValues("decreased").Inc()
							break
						}
					}
				}
				for _, m := range src.Metrics {
					switch {
					case m.Availability == wireNotExposed:
						o.Values = append(o.Values, missing(wireNotExposed))
					case o.Status == "ok":
						o.Values = append(o.Values, decimal(current.values[m.Name].value))
					default:
						reason := wireReadError
						if o.Status == wireSourceUnavailable {
							reason = wireSourceUnavailable
						}
						o.Values = append(o.Values, missing(reason))
					}
				}
				if o.Status == "ok" {
					nr.objects[key] = current
				}
				r.health.Poll.WithLabelValues(src.Kind, o.Status).Inc()
				result.observations = append(result.observations, o)
			}
			if result.changed {
				nr.invalid = true
			}
			results <- result
		}(reader)
	}
	wg.Wait()
	close(results)
	all := []Observation{}
	changed := false
	for result := range results {
		all = append(all, result.observations...)
		changed = changed || result.changed
	}
	unavailable := 0
	for _, o := range all {
		if o.Status != "ok" {
			unavailable++
		}
	}
	r.health.Unavailable.Set(float64(unavailable))
	sort.Slice(all, func(i, j int) bool { return all[i].SourceID < all[j].SourceID })
	return all, changed
}

type windowBuffer struct {
	seq          int64
	start        Point
	observations []Observation
}

//nolint:gocognit,gocyclo,cyclop,funlen // Keep the bounded wire/lifecycle transition and its failure paths together.
func (r *Runner) flush(w *windowBuffer, s *snapshot, contextEvent Event, activeUntil int64, end Point) {
	if len(s.data.Sources) == 0 {
		return
	}
	base := SamplesData{
		ContractVersion:   ContractVersion,
		WindowSeq:         w.seq,
		WindowStartMonoNS: ns(w.seq * WindowNS),
		WindowEndMonoNS:   ns((w.seq + 1) * WindowNS),
		StartAnchor:       w.start,
		Anchor:            end,
		ClockContinuity:   continuity(w.start, end),
		Observations:      []Observation{},
	}
	from := max(s.activeFrom, w.seq*WindowNS)
	until := min(activeUntil, (w.seq+1)*WindowNS)
	// Eligible scheduled tick instants are in the context/window half-open interval.
	expected := max(int64(0), (until+TickNS-1)/TickNS-(from+TickNS-1)/TickNS)
	expected = min(expected, 10)
	for _, src := range s.data.Sources {
		items := []Observation{}
		good := true
		contextChanged := false
		for _, o := range w.observations {
			if o.SourceID == src.ID {
				items = append(items, o)
				if o.Status == wireSourceUnavailable {
					contextChanged = true
				}
				if o.Status != "ok" {
					good = false
				}
			}
		}
		attempted := int64(len(items))
		status, reason := wireObserved, wireNone
		switch {
		case expected == 0:
			status, reason = wireNotApplicable, "startup"
		case attempted == 0:
			status, reason = "not_observed", wireSamplerLate
		case attempted < expected:
			status, reason = "partially_observed", wireSamplerLate
		case !good:
			status, reason = "partially_observed", "read_failed"
			if contextChanged {
				reason = "context_changed"
			}
		}
		if attempted > expected { // Never emit an impossible summary on a transition boundary.
			r.health.Dropped.WithLabelValues(SamplesEvent, "record_invalid").Inc()
			continue
		}
		result := SamplesDataSourceResultsItem{
			SourceID:       src.ID,
			Status:         status,
			ExpectedPolls:  expected,
			AttemptedPolls: attempted,
			MissedPolls:    expected - attempted,
			Reason:         reason,
		}
		base.SourceResults = append(base.SourceResults, result)
		base.Observations = append(base.Observations, items...)
		if expected > attempted {
			r.health.Missed.WithLabelValues(wireSamplerLate).Add(float64(expected - attempted))
		}
	}
	// Eight sources per fragment bounds the worst-case observation payload while
	// preserving whole-source summaries. All fragments share the same anchors.
	count := (len(base.SourceResults) + 7) / 8
	for part := range count {
		d := base
		d.FragmentIndex = int64(part)
		d.FragmentCount = int64(count)
		d.SourceResults = base.SourceResults[part*8 : min((part+1)*8, len(base.SourceResults))]
		d.Observations = []Observation{}
		selected := map[string]bool{}
		for _, sr := range d.SourceResults {
			selected[sr.SourceID] = true
		}
		for _, o := range base.Observations {
			if selected[o.SourceID] {
				d.Observations = append(d.Observations, o)
			}
		}
		r.exporter.Enqueue(r.event(SamplesEvent, contextEvent.ContextID, d, end), contextEvent)
	}
}

// LogStart surfaces integration errors without terminating or changing the shaper.
func LogStart(ctx context.Context, cfg Config, log logrus.FieldLogger) (*Runner, error) {
	runner, err := Start(ctx, cfg, log)
	if err != nil {
		return nil, fmt.Errorf("start network observations: %w", err)
	}
	return runner, nil
}
