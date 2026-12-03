//go:build linux

package observation

import (
	"math"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/sdk/instrumentation"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

const (
	maxPointValue = math.MaxInt64
	unitPacket    = "{packet}"
)

type counter struct{ metric, unit, value string }

var (
	//nolint:gochecknoglobals // Immutable metric vocabulary.
	linkCounters = []struct{ metric, unit, rx, tx string }{
		{"brakebear.link.io", "By", valueRxBytes, valueTxBytes},
		{"brakebear.link.packets", unitPacket, valueRxPackets, valueTxPackets},
		{"brakebear.link.errors", "{error}", valueRxErrors, valueTxErrors},
		{"brakebear.link.dropped", unitPacket, valueRxDropped, valueTxDropped},
	}
	//nolint:gochecknoglobals // Immutable metric vocabulary.
	tcCounters = []counter{
		{"sent", "By", valueBytes},
		{valuePackets, unitPacket, valuePackets},
		{"dropped", unitPacket, valueDrops},
		{valueOverlimits, "{event}", valueOverlimits},
		{valueRequeues, "{event}", valueRequeues},
	}
	//nolint:gochecknoglobals // Immutable metric vocabulary.
	tcGauges = []counter{
		{valueBacklog, "By", valueBacklog},
		{valueQlen, unitPacket, valueQlen},
	}
	//nolint:gochecknoglobals // Immutable metric vocabulary.
	configGauges = []counter{
		{metricTxQueueLen, unitPacket, paramTxQueueLen},
		{metricClassRate, "bit/s", paramRate},
		{"brakebear.class.ceil", "bit/s", paramCeil},
		{"brakebear.class.burst", "By", paramBurst},
		{"brakebear.class.cburst", "By", paramCburst},
		{"brakebear.class.quantum", "By", paramQuantum},
		{"brakebear.qdisc.limit", unitPacket, paramLimitPackets},
		{"brakebear.qdisc.byte_limit", "By", paramLimitBytes},
	}
	//nolint:gochecknoglobals // Immutable metric vocabulary.
	counterValue = map[string]bool{
		valueRxBytes: true, valueTxBytes: true, valueRxPackets: true, valueTxPackets: true, valueRxErrors: true, valueTxErrors: true,
		valueRxDropped: true, valueTxDropped: true, valueBytes: true, valuePackets: true, valueDrops: true, valueOverlimits: true, valueRequeues: true,
	}
)

func scope() instrumentation.Scope {
	return instrumentation.Scope{Name: scopeName, Version: buildVersion()}
}

type batch struct {
	time    time.Time
	epoch   time.Time
	fresh   time.Time
	points  int
	order   []string
	metrics map[string]*metricdata.Metrics
}

func newBatch(now, epoch time.Time) *batch {
	return &batch{time: now, epoch: epoch, fresh: now, metrics: map[string]*metricdata.Metrics{}}
}

func (b *batch) metric(name, unit string, empty metricdata.Aggregation) *metricdata.Metrics {
	m, ok := b.metrics[name]
	if !ok {
		m = &metricdata.Metrics{Name: name, Unit: unit, Data: empty}
		b.metrics[name] = m
		b.order = append(b.order, name)
	}
	b.points++
	return m
}

func (b *batch) list() []metricdata.Metrics {
	out := make([]metricdata.Metrics, 0, len(b.order))
	for _, name := range b.order {
		out = append(out, *b.metrics[name])
	}
	return out
}

func (b *batch) merge(from *batch) {
	for _, name := range from.order {
		src := from.metrics[name]
		b.points += pointCount(src.Data)
		dst, ok := b.metrics[name]
		if !ok {
			m := *src
			b.metrics[name] = &m
			b.order = append(b.order, name)
			continue
		}
		switch d := dst.Data.(type) {
		case metricdata.Sum[int64]:
			s, _ := src.Data.(metricdata.Sum[int64])
			d.DataPoints = append(d.DataPoints, s.DataPoints...)
			dst.Data = d
		case metricdata.Gauge[int64]:
			g, _ := src.Data.(metricdata.Gauge[int64])
			d.DataPoints = append(d.DataPoints, g.DataPoints...)
			dst.Data = d
		case metricdata.Gauge[float64]:
			g, _ := src.Data.(metricdata.Gauge[float64])
			d.DataPoints = append(d.DataPoints, g.DataPoints...)
			dst.Data = d
		}
	}
}

func pointCount(data metricdata.Aggregation) int {
	switch d := data.(type) {
	case metricdata.Sum[int64]:
		return len(d.DataPoints)
	case metricdata.Gauge[int64]:
		return len(d.DataPoints)
	case metricdata.Gauge[float64]:
		return len(d.DataPoints)
	}
	return 0
}

func pointValue(v uint64) (int64, bool) {
	if v > maxPointValue {
		return 0, false
	}
	return int64(v), true
}

func (b *batch) sum(name, unit string, start time.Time, value uint64, attrs attribute.Set) {
	v, ok := pointValue(value)
	if !ok {
		return
	}
	m := b.metric(name, unit, metricdata.Sum[int64]{Temporality: metricdata.CumulativeTemporality, IsMonotonic: true})
	data, _ := m.Data.(metricdata.Sum[int64])
	data.DataPoints = append(data.DataPoints, metricdata.DataPoint[int64]{Attributes: attrs, StartTime: start, Time: b.time, Value: v})
	m.Data = data
}

func (b *batch) gaugeInt(name, unit string, value int64, attrs attribute.Set) {
	m := b.metric(name, unit, metricdata.Gauge[int64]{})
	data, _ := m.Data.(metricdata.Gauge[int64])
	data.DataPoints = append(data.DataPoints, metricdata.DataPoint[int64]{Attributes: attrs, StartTime: b.epoch, Time: b.time, Value: value})
	m.Data = data
}

func (b *batch) gaugeFloat(name, unit string, value float64, attrs attribute.Set) {
	m := b.metric(name, unit, metricdata.Gauge[float64]{})
	data, _ := m.Data.(metricdata.Gauge[float64])
	data.DataPoints = append(data.DataPoints, metricdata.DataPoint[float64]{Attributes: attrs, StartTime: b.epoch, Time: b.time, Value: value})
	m.Data = data
}

func (src *source) startOf(value string, now time.Time) time.Time {
	if src.starts == nil {
		src.starts = map[string]time.Time{}
	}
	start, ok := src.starts[value]
	if !ok {
		start = now
		src.starts[value] = start
	}
	return start
}

func (b *batch) source(src *source, o kernelObject) {
	if src.kind == kindLink {
		b.link(src, o)
	} else {
		b.tc(src, o)
	}
	if src.configDue {
		src.configDue = false
		b.config(src, o)
	}
}

func (b *batch) link(src *source, o kernelObject) {
	for _, c := range linkCounters {
		if v, ok := o.values[c.rx]; ok {
			b.sum(c.metric, c.unit, src.startOf(c.rx, b.fresh), v, src.rx)
		}
		if v, ok := o.values[c.tx]; ok {
			b.sum(c.metric, c.unit, src.startOf(c.tx, b.fresh), v, src.tx)
		}
	}
}

func (b *batch) tc(src *source, o kernelObject) {
	prefix := "brakebear." + src.kind + "."
	for _, c := range tcCounters {
		if v, ok := o.values[c.value]; ok {
			b.sum(prefix+c.metric, c.unit, src.startOf(c.value, b.fresh), v, src.attrs)
		}
	}
	for _, g := range tcGauges {
		if v, ok := o.values[g.value]; ok {
			if n, ok := pointValue(v); ok {
				b.gaugeInt(prefix+g.metric, g.unit, n, src.attrs)
			}
		}
	}
}

func (b *batch) config(src *source, o kernelObject) {
	for _, g := range configGauges {
		if v, ok := o.params[g.value]; ok {
			if n, ok := pointValue(v); ok {
				b.gaugeInt(g.metric, g.unit, n, src.attrs)
			}
		}
	}
	if v, ok := o.params[paramDelay]; ok {
		b.gaugeFloat("brakebear.netem.delay", "s", float64(v)/1e9, src.attrs)
	}
	if v, ok := o.params[paramJitter]; ok {
		b.gaugeFloat("brakebear.netem.jitter", "s", float64(v)/1e9, src.attrs)
	}
	if v, ok := o.params[paramLoss]; ok {
		b.gaugeFloat("brakebear.netem.loss", "1", float64(v)/math.MaxUint32, src.attrs)
	}
}
