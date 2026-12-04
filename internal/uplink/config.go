package uplink

import (
	"errors"
	"fmt"
	"time"

	"github.com/ethpandaops/brakebear/internal/types"
)

const (
	maxClients               = 15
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
	if _, err := types.ParseRate(c.DownloadRate); err != nil {
		return fmt.Errorf("uplink.download_rate: %w", err)
	}
	if _, err := types.ParseRate(c.UploadRate); err != nil {
		return fmt.Errorf("uplink.upload_rate: %w", err)
	}
	if len(c.Clients) == 0 || len(c.Clients) > maxClients {
		return fmt.Errorf("uplink.clients must list 1 to %d containers", maxClients)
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
