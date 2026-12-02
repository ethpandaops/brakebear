//go:build linux

package observation

import (
	"bytes"
	"encoding/json"
	"reflect"
	"time"
)

// comparableContext removes observation times and generation bookkeeping, not
// topology, configuration, missing markers or descriptor widths.
func comparableContext(data ContextData) []byte {
	raw, err := json.Marshal(data)
	if err != nil {
		return nil
	}
	var value map[string]any
	if json.Unmarshal(raw, &value) != nil {
		return nil
	}
	delete(value, "observed_at")
	delete(value, "previous_context_id")
	sources, _ := value["sources"].([]any)
	for _, source := range sources {
		s, _ := source.(map[string]any)
		delete(s, "generation")
		delete(s, "continuity_reason")
		if c, ok := s["config"].(map[string]any); ok {
			delete(c, "observed_at")
		}
	}
	classifiers, _ := value["classifiers"].([]any)
	for _, classifier := range classifiers {
		if c, ok := classifier.(map[string]any); ok {
			delete(c, "observed_at")
		}
	}
	out, err := json.Marshal(value)
	if err != nil {
		return nil
	}
	return out
}

// Reconciliation keeps the existing snapshot/sockets when nothing changed.
// Monitors remain open across the refresh, so same-handle replacement cannot
// masquerade as continuity. Any uncertainty forces fresh generations.
func reconcileSnapshot(old, fresh *snapshot) bool {
	if old == nil {
		return false
	}
	continuous := true
	for _, nr := range old.readers {
		changed, err := nr.reader.Changed()
		if changed || err != nil {
			nr.invalid = true
		}
		if nr.invalid {
			continuous = false
		}
	}
	if !continuous {
		return false
	}
	oldContext, freshContext := comparableContext(old.data), comparableContext(fresh.data)
	if len(oldContext) == 0 || len(freshContext) == 0 || !bytes.Equal(oldContext, freshContext) {
		return false
	}
	for _, nr := range old.readers {
		var next *namespaceReader
		for _, candidate := range fresh.readers {
			if candidate.id == nr.id {
				next = candidate
				break
			}
		}
		if next == nil {
			return false
		}
		if !objectsContinuous(nr.objects, next.objects) {
			return false
		}
	}
	return true
}

func (r *Runner) fail(component string) {
	r.health.Failed.WithLabelValues(component).Inc()
	r.health.Running.Set(0)
	if r.cancel != nil {
		r.cancel()
	}
}

// A failed observer stops as a unit. It does not resume with potentially corrupt
// state, and it never cancels the caller's shaping context.
func (r *Runner) recoverWorker(component string) {
	if recover() != nil {
		r.log.WithField("component", component).Error("Observation panicked; observer stopped, shaping unaffected")
		r.fail(component)
	}
}
func (r *Runner) guarded(component string, fn func()) { defer r.recoverWorker(component); fn() }

// kernelReading permits deterministic failures without real network changes.
type kernelReading interface {
	Read(deadline time.Time) ([]kernelObject, error)
	dumpAt(kind int, index int, parent uint32, deadline time.Time) ([][]byte, error)
	Changed() (bool, error)
	Close()
}

func objectsContinuous(old, fresh map[string]kernelObject) bool {
	for key, before := range old {
		after, ok := fresh[key]
		if !ok || after.options != before.options || !reflect.DeepEqual(after.params, before.params) {
			return false
		}
		for _, metric := range sourceMetrics(before) {
			if metric.Kind == wireCounter && metric.Availability == wireAvailable && after.values[metric.Name].value < before.values[metric.Name].value {
				return false
			}
		}
	}
	return true
}
