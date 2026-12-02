package observation

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

const (
	ContextEvent          = "eth.infra.network_context"
	SamplesEvent          = "eth.infra.network_samples"
	ContractVersion       = "brakebear.network/0.1"
	TickNS          int64 = 100_000_000
	WindowNS        int64 = 1_000_000_000
	MaxSources            = 64
)

type Value = any

type Event struct {
	SchemaVersion   string `json:"schema_version"    mapstructure:"schema_version"`
	EventName       string `json:"event_name"        mapstructure:"event_name"`
	NodeID          string `json:"node_id"           mapstructure:"node_id"`
	ServiceName     string `json:"service_name"      mapstructure:"service_name"`
	ProcessID       string `json:"process_id"        mapstructure:"process_id"`
	EventSeq        int64  `json:"event_seq"         mapstructure:"event_seq"`
	ContextID       string `json:"context_id"        mapstructure:"context_id"`
	TimestampUnixNS string `json:"timestamp_unix_ns" mapstructure:"timestamp_unix_ns"`
	Mode            string `json:"mode"              mapstructure:"mode"`
	Data            any    `json:"data"              mapstructure:"data"`
}

func missing(reason string) any { return map[string]string{"missing": reason} }
func unknown(value string) any {
	if value == "" {
		return missing(wireUnknown)
	}
	return value
}
func decimal(n uint64) string { return strconv.FormatUint(n, 10) }
func ns(n int64) string       { return strconv.FormatInt(n, 10) }
func parseNS(n string) int64  { value, _ := strconv.ParseInt(n, 10, 64); return value }
func uuidString() string      { return uuid.NewString() }

//go:embed schema.json
var schemaJSON []byte

func newValidator() (*jsonschema.Schema, error) {
	var doc any
	if err := json.Unmarshal(schemaJSON, &doc); err != nil {
		return nil, fmt.Errorf("newValidator: %w", err)
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource("schema.json", doc); err != nil {
		return nil, fmt.Errorf("newValidator: %w", err)
	}
	schema, err := c.Compile("schema.json")
	if err != nil {
		return nil, fmt.Errorf("compile observation schema: %w", err)
	}
	return schema, nil
}

func validateRecord(s *jsonschema.Schema, e Event) ([]byte, error) {
	data, err := json.Marshal(e)
	if err != nil {
		return nil, fmt.Errorf("validateRecord: %w", err)
	}
	limit := 256 << 10
	if e.EventName == ContextEvent {
		limit = 512 << 10
	}
	if len(data) > limit {
		return nil, fmt.Errorf("record exceeds %d bytes", limit)
	}
	var v any
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	if err = d.Decode(&v); err != nil {
		return nil, fmt.Errorf("validateRecord: %w", err)
	}
	if err = s.Validate(v); err != nil {
		return nil, fmt.Errorf("validateRecord: %w", err)
	}
	return data, nil
}

type Clock struct{ origin time.Time }

func NewClock() *Clock       { return &Clock{origin: time.Now()} }
func (c *Clock) Mono() int64 { return time.Since(c.origin).Nanoseconds() }
func (c *Clock) Point() Point {
	before := c.Mono()
	wall := time.Now().UnixNano()
	after := c.Mono()
	return Point{UnixNS: ns(wall), MonoNS: ns(before), PairSpanNS: ns(after - before)}
}

func continuity(a, b Point) string {
	delta := (parseNS(b.UnixNS) - parseNS(a.UnixNS)) - (parseNS(b.MonoNS) - parseNS(a.MonoNS))
	if delta < 0 {
		delta = -delta
	}
	if delta > 1_000_000+parseNS(a.PairSpanNS)+parseNS(b.PairSpanNS)+2 {
		return "discontinuity"
	}
	return "within_tolerance"
}
