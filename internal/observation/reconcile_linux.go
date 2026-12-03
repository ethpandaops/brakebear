//go:build linux

package observation

import (
	"context"
	"maps"
	"time"
)

type kernelReading interface {
	Read(deadline time.Time) ([]kernelObject, error)
	dumpAt(kind int, index int, parent uint32, deadline time.Time) ([][]byte, error)
	Changed() (bool, error)
	Close()
}

func continuousReaders(old, fresh *snapshot) map[string]bool {
	result := map[string]bool{}
	for _, nr := range old.readers {
		if changed, err := nr.reader.Changed(); changed || err != nil {
			nr.invalid = true
		}
		if nr.invalid {
			continue
		}
		for _, next := range fresh.readers {
			if next.id == nr.id && next.rereadCounters() && objectsContinuous(nr.objects, next.objects) {
				result[nr.id] = true
			}
		}
	}
	return result
}

func (nr *namespaceReader) rereadCounters() bool {
	objects, err := nr.reader.Read(time.Now().Add(readTimeout))
	if err != nil {
		return false
	}
	for _, o := range objects {
		if _, ok := nr.objects[o.key]; ok {
			nr.objects[o.key] = o
		}
	}
	return true
}

func unchanged(old, fresh *snapshot, continuous map[string]bool) bool {
	return len(continuous) == len(old.readers) && len(old.readers) == len(fresh.readers) && old.fingerprint == fresh.fingerprint
}

func inheritStartTimes(old, fresh *snapshot, continuous map[string]bool) {
	for _, nr := range old.readers {
		if !continuous[nr.id] {
			continue
		}
		for _, next := range fresh.readers {
			if next.id != nr.id {
				continue
			}
			for _, src := range next.sources {
				for _, before := range nr.sources {
					if before.key == src.key && before.attrs.Equals(&src.attrs) {
						src.start = before.start
					}
				}
			}
		}
	}
}

func objectsContinuous(old, fresh map[string]kernelObject) bool {
	for key, before := range old {
		after, ok := fresh[key]
		if !ok || !sameObject(before, after) || decreased(before, after) {
			return false
		}
	}
	return true
}

func sameObject(a, b kernelObject) bool {
	if a.options != b.options || a.tcKind != b.tcKind || a.name != b.name || !maps.Equal(a.params, b.params) || len(a.values) != len(b.values) {
		return false
	}
	for name := range a.values {
		if _, ok := b.values[name]; !ok {
			return false
		}
	}
	return true
}

func decreased(before, after kernelObject) bool {
	for name, value := range before.values {
		if counterValue[name] && after.values[name] < value {
			return true
		}
	}
	return false
}

func (r *Runner) fail(ctx context.Context, component string) {
	r.failed = true
	r.health.failures.Add(ctx, 1, componentAttr(component))
	r.cancel()
}

func (r *Runner) recoverWorker(ctx context.Context, component string) {
	if recover() != nil {
		r.log.WithField("component", component).Error("Observation panicked; observer stopped, shaping unaffected")
		r.mu.Lock()
		defer r.mu.Unlock()
		r.fail(ctx, component)
	}
}

func (r *Runner) guarded(ctx context.Context, component string, fn func()) {
	defer r.recoverWorker(ctx, component)
	fn()
}
