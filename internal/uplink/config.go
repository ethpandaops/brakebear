package uplink

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ethpandaops/brakebear/internal/types"
)

const (
	maxClients               = 8
	defaultReconcileInterval = 10 * time.Second
)

// Config shapes every listed client container through one shared node uplink.
// Traffic counts against the limit only when it crosses the host's uplink
// interface, so local container, bridge and loopback traffic never does.
type Config struct {
	Enabled bool `mapstructure:"enabled"`
	// Interface is the host uplink. Empty selects the IPv4 default-route interface.
	Interface string `mapstructure:"interface"`
	// Network is the Docker network whose bridge carries the clients' routed downloads.
	Network           string   `mapstructure:"network"`
	DownloadRate      string   `mapstructure:"download_rate"`
	UploadRate        string   `mapstructure:"upload_rate"`
	Clients           []Client `mapstructure:"clients"`
	ReconcileInterval string   `mapstructure:"reconcile_interval"`
	// Latency is the added round trip, applied half on upload and half on download.
	Latency string `mapstructure:"latency"`
	// Jitter varies the latency, split across the directions the same way.
	Jitter string `mapstructure:"jitter"`
	// Loss drops this percentage of client packets in each direction.
	Loss string `mapstructure:"loss"`
}

// Client is one container whose internet traffic shares the uplink limit.
type Client struct {
	Name string `mapstructure:"name"`
}

func (c *Config) Validate() error {
	if !c.Enabled {
		return nil
	}
	if c.Network == "" {
		return errors.New("uplink.network is required")
	}
	if len(c.Clients) == 0 || len(c.Clients) > maxClients {
		return fmt.Errorf("uplink.clients must list 1 to %d containers", maxClients)
	}
	for name, rate := range map[string]string{"uplink.download_rate": c.DownloadRate, "uplink.upload_rate": c.UploadRate} {
		if err := validRate(rate, len(c.Clients)); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	seen := map[string]bool{}
	for _, cl := range c.Clients {
		if cl.Name == "" {
			return errors.New("uplink.clients entries need a name")
		}
		if seen[cl.Name] {
			return fmt.Errorf("uplink.clients lists %s twice", cl.Name)
		}
		seen[cl.Name] = true
	}
	if _, err := c.reconcileInterval(); err != nil {
		return err
	}
	if _, err := c.emulation(); err != nil {
		return err
	}
	return nil
}

// emulation is the netem setting for one direction of a client lane, or nil
// when no latency, jitter or loss is configured.
type emulation struct {
	delay, jitter time.Duration
	loss          float64
}

func (c *Config) emulation() (*emulation, error) {
	if c.Latency == "" && c.Jitter == "" && c.Loss == "" {
		return nil, nil //nolint:nilnil // No latency, jitter or loss configured.
	}
	e := &emulation{}
	for name, v := range map[string]string{"uplink.latency": c.Latency, "uplink.jitter": c.Jitter} {
		if strings.Contains(v, ".") {
			return nil, fmt.Errorf("%s %q: use a whole number in a smaller unit", name, v)
		}
	}
	if c.Latency != "" {
		d, err := types.ParseDuration(c.Latency)
		if err != nil {
			return nil, fmt.Errorf("uplink.latency: %w", err)
		}
		e.delay = time.Duration(d.ToNanoseconds() / 2) //nolint:gosec // Parsed durations are far below MaxInt64.
	}
	if c.Jitter != "" {
		if c.Latency == "" {
			return nil, errors.New("uplink.jitter needs uplink.latency")
		}
		d, err := types.ParseDuration(c.Jitter)
		if err != nil {
			return nil, fmt.Errorf("uplink.jitter: %w", err)
		}
		e.jitter = time.Duration(d.ToNanoseconds() / 2) //nolint:gosec // Parsed durations are far below MaxInt64.
		if e.jitter > e.delay {
			return nil, errors.New("uplink.jitter must not exceed uplink.latency")
		}
	}
	if c.Loss != "" {
		l, err := types.ParseLoss(c.Loss)
		if err != nil {
			return nil, fmt.Errorf("uplink.loss: %w", err)
		}
		e.loss = *l
	}
	return e, nil
}

func validRate(s string, clients int) error {
	if strings.Contains(s, ".") {
		return fmt.Errorf("%q: use a whole number in a smaller unit", s)
	}
	r, err := types.ParseRate(s)
	if err != nil {
		return fmt.Errorf("parse rate: %w", err)
	}
	if r.ToBytes()*8/uint64(clients) < 8000 { //nolint:gosec // clients is between 1 and maxClients.
		return fmt.Errorf("%q leaves each of %d clients under 8kbit", s, clients)
	}
	return nil
}

func (c *Config) reconcileInterval() (time.Duration, error) {
	if c.ReconcileInterval == "" {
		return defaultReconcileInterval, nil
	}
	d, err := time.ParseDuration(c.ReconcileInterval)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("uplink.reconcile_interval: invalid duration %q", c.ReconcileInterval)
	}
	return d, nil
}
