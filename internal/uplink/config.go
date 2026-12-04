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
	return nil
}

func validRate(s string, clients int) error {
	if strings.Contains(s, ".") {
		return fmt.Errorf("%q: use a whole number in a smaller unit", s)
	}
	r, err := types.ParseRate(s)
	if err != nil {
		return err
	}
	if r.ToBytes()*8/uint64(clients) < 8000 {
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
