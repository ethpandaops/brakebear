package uplink

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/docker/docker/api/types/events"
	"github.com/docker/docker/api/types/filters"
	"github.com/docker/docker/api/types/network"
	"github.com/docker/docker/client"
	"github.com/sirupsen/logrus"

	"github.com/ethpandaops/brakebear/internal/types"
)

const (
	commandTimeout = 10 * time.Second
	retryDelay     = 2 * time.Second
	debounce       = 200 * time.Millisecond
)

// Controller keeps the shared uplink trees and the client mark chains in
// place for as long as its context lives, and removes them afterwards.
type Controller struct {
	cfg       Config
	log       logrus.FieldLogger
	cli       *client.Client
	upload    *types.Rate
	download  *types.Rate
	interval  time.Duration
	uplink    string
	bridge    string
	rules     map[bool]string
	installed map[string]bool
	tables    map[bool]string
}

func New(cfg Config, log logrus.FieldLogger) (*Controller, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	upload, _ := types.ParseRate(cfg.UploadRate)
	download, _ := types.ParseRate(cfg.DownloadRate)
	interval, _ := cfg.reconcileInterval()
	return &Controller{
		cfg:       cfg,
		log:       log.WithField("package", "uplink"),
		upload:    upload,
		download:  download,
		interval:  interval,
		rules:     map[bool]string{},
		installed: map[string]bool{},
	}, nil
}

// Devices are the host interfaces the uplink trees live on.
type Devices struct {
	Uplink string
	Bridge string
}

// ResolveDevices finds the uplink interface and the bridge of the configured
// Docker network.
func ResolveDevices(ctx context.Context, cfg Config) (Devices, error) {
	cli, err := client.NewClientWithOpts(client.FromEnv, client.WithAPIVersionNegotiation())
	if err != nil {
		return Devices{}, fmt.Errorf("docker client: %w", err)
	}
	defer cli.Close()
	devs := Devices{Uplink: cfg.Interface}
	if devs.Uplink == "" {
		if devs.Uplink, err = defaultRouteInterface(ctx); err != nil {
			return Devices{}, err
		}
	}
	if devs.Bridge, err = bridgeName(ctx, cli, cfg.Network); err != nil {
		return Devices{}, err
	}
	return devs, nil
}

// Run blocks until ctx is cancelled. It returns an error when shaping can no
// longer be kept in place, including when the network's bridge changes.
func (c *Controller) Run(ctx context.Context, devs Devices) error {
	cli, err := client.NewClientWithOpts(client.FromEnv, client.WithAPIVersionNegotiation())
	if err != nil {
		return fmt.Errorf("docker client: %w", err)
	}
	c.cli = cli
	defer cli.Close()

	c.uplink, c.bridge = devs.Uplink, devs.Bridge
	c.tables = detectTables(ctx)
	defer c.cleanup()

	if err := c.reconcile(ctx); err != nil {
		return fmt.Errorf("initial uplink setup: %w", err)
	}
	c.log.WithFields(logrus.Fields{
		"uplink": c.uplink, "bridge": c.bridge, "iptables": c.tables[false], "upload": c.cfg.UploadRate, "download": c.cfg.DownloadRate,
	}).Info("Uplink shaping active")

	changes := make(chan struct{}, 1)
	go c.watchEvents(ctx, changes)
	ticker := time.NewTicker(c.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-changes:
			time.Sleep(debounce)
		case <-ticker.C:
		}
		if err := c.reconcile(ctx); err != nil && ctx.Err() == nil {
			return fmt.Errorf("uplink reconcile: %w", err)
		}
	}
}

func (c *Controller) watchEvents(ctx context.Context, changes chan<- struct{}) {
	args := filters.NewArgs(
		filters.Arg("type", string(events.ContainerEventType)),
		filters.Arg("type", string(events.NetworkEventType)),
		filters.Arg("event", "start"), filters.Arg("event", "die"), filters.Arg("event", "destroy"),
		filters.Arg("event", "connect"), filters.Arg("event", "disconnect"),
	)
	for ctx.Err() == nil {
		msgs, errs := c.cli.Events(ctx, events.ListOptions{Filters: args})
	stream:
		for {
			select {
			case <-ctx.Done():
				return
			case <-msgs:
				select {
				case changes <- struct{}{}:
				default:
				}
			case err := <-errs:
				c.log.WithError(err).Warn("Docker event stream ended; resubscribing")
				break stream
			}
		}
		select {
		case <-ctx.Done():
		case <-time.After(retryDelay):
		}
	}
}

func (c *Controller) reconcile(ctx context.Context) error {
	bridge, err := bridgeName(ctx, c.cli, c.cfg.Network)
	if err != nil {
		return err
	}
	if bridge != c.bridge {
		return fmt.Errorf("network %s moved from bridge %s to %s", c.cfg.Network, c.bridge, bridge)
	}
	if err := c.ensureTree(ctx, c.uplink, c.upload); err != nil {
		return err
	}
	if err := c.ensureTree(ctx, c.bridge, c.download); err != nil {
		return err
	}
	addrs := c.clientAddrs(ctx)
	for _, ipv6 := range []bool{false, true} {
		if err := c.ensureMarks(ctx, addrs, ipv6); err != nil {
			return err
		}
	}
	return nil
}

func bridgeName(ctx context.Context, cli *client.Client, name string) (string, error) {
	nw, err := cli.NetworkInspect(ctx, name, network.InspectOptions{})
	if err != nil {
		return "", fmt.Errorf("inspect network %s: %w", name, err)
	}
	if bridge := nw.Options["com.docker.network.bridge.name"]; bridge != "" {
		return bridge, nil
	}
	if len(nw.ID) < 12 {
		return "", fmt.Errorf("network %s has no bridge device", name)
	}
	return "br-" + nw.ID[:12], nil
}

func (c *Controller) clientAddrs(ctx context.Context) []clientAddrs {
	out := make([]clientAddrs, len(c.cfg.Clients))
	for i, cl := range c.cfg.Clients {
		info, err := c.cli.ContainerInspect(ctx, cl.Name)
		if err != nil || info.State == nil || !info.State.Running || info.NetworkSettings == nil {
			continue
		}
		if ep := info.NetworkSettings.Networks[c.cfg.Network]; ep != nil {
			out[i] = clientAddrs{IPv4: ep.IPAddress, IPv6: ep.GlobalIPv6Address}
		}
	}
	return out
}

func (c *Controller) ensureTree(ctx context.Context, dev string, limit *types.Rate) error {
	out, err := run(ctx, nil, "tc", "qdisc", "show", "dev", dev, "root")
	if err != nil {
		return fmt.Errorf("read root qdisc on %s: %w", dev, err)
	}
	if strings.Contains(out, "htb "+rootHandle+" root") {
		if c.installed[dev] {
			return nil
		}
		c.log.WithField("device", dev).Warn("Replacing uplink tree left by an earlier run")
		c.removeTree(ctx, dev)
	}
	c.log.WithFields(logrus.Fields{"device": dev, "limit": tcRate(limit)}).Info("Installing uplink tree")
	for _, cmd := range treeCommands(dev, limit, len(c.cfg.Clients)) {
		if _, err := run(ctx, nil, cmd...); err != nil {
			c.removeTree(context.Background(), dev)
			return fmt.Errorf("install tree on %s: %w", dev, err)
		}
	}
	for i, cl := range c.cfg.Clients {
		c.log.WithFields(logrus.Fields{"device": dev, "class": clientClass(i), "client": cl.Name}).Info("Client lane")
	}
	c.installed[dev] = true
	return nil
}

func (c *Controller) ensureMarks(ctx context.Context, addrs []clientAddrs, ipv6 bool) error {
	bin := c.tables[ipv6]
	rules := markRules(c.uplink, addrs, ipv6)
	input := restoreInput(rules)
	changed := c.rules[ipv6] != input
	if changed || !c.rulesPresent(ctx, bin, rules) {
		if !changed {
			c.log.WithField("family", bin).Warn("Client mark rules were missing; restoring them")
		}
		if _, err := run(ctx, []byte(input), bin+"-restore", "--noflush"); err != nil {
			return fmt.Errorf("%s-restore: %w", bin, err)
		}
	}
	if _, err := run(ctx, nil, bin, "-t", "mangle", "-C", "FORWARD", "-j", chainName); err != nil {
		if _, err := run(ctx, nil, bin, "-t", "mangle", "-I", "FORWARD", "1", "-j", chainName); err != nil {
			return fmt.Errorf("%s jump: %w", bin, err)
		}
	}
	if c.rules[ipv6] != input {
		c.rules[ipv6] = input
		c.log.WithFields(logrus.Fields{"family": bin, "addresses": addrs}).Info("Client marks updated")
	}
	return nil
}

func (c *Controller) rulesPresent(ctx context.Context, bin string, rules [][]string) bool {
	if _, err := run(ctx, nil, bin, "-t", "mangle", "-S", chainName); err != nil {
		return false
	}
	for _, r := range rules {
		if _, err := run(ctx, nil, append([]string{bin, "-t", "mangle", "-C", chainName}, r...)...); err != nil {
			return false
		}
	}
	return true
}

func (c *Controller) removeTree(ctx context.Context, dev string) {
	out, err := run(ctx, nil, "tc", "qdisc", "show", "dev", dev, "root")
	if err != nil || !strings.Contains(out, "htb "+rootHandle+" root") {
		return
	}
	if _, err := run(ctx, nil, "tc", "qdisc", "del", "dev", dev, "root"); err != nil {
		c.log.WithError(err).WithField("device", dev).Warn("Removing uplink tree failed")
	}
}

func (c *Controller) cleanup() {
	ctx, cancel := context.WithTimeout(context.Background(), 3*commandTimeout)
	defer cancel()
	for _, dev := range []string{c.uplink, c.bridge} {
		if dev != "" {
			c.removeTree(ctx, dev)
		}
	}
	for _, bin := range c.tables {
		_, _ = run(ctx, nil, bin, "-t", "mangle", "-D", "FORWARD", "-j", chainName)
		_, _ = run(ctx, nil, bin, "-t", "mangle", "-F", chainName)
		_, _ = run(ctx, nil, bin, "-t", "mangle", "-X", chainName)
	}
	c.log.Info("Uplink shaping removed")
}

// detectTables picks the iptables backend Docker's own chains live in, so the
// mark chain is evaluated next to them instead of in a second, unseen ruleset.
func detectTables(ctx context.Context) map[bool]string {
	for _, backend := range []string{"nft", "legacy"} {
		if _, err := run(ctx, nil, "iptables-"+backend, "-t", "nat", "-S", "DOCKER"); err == nil {
			return map[bool]string{false: "iptables-" + backend, true: "ip6tables-" + backend}
		}
	}
	return map[bool]string{false: "iptables", true: "ip6tables"}
}

func defaultRouteInterface(ctx context.Context) (string, error) {
	out, err := run(ctx, nil, "ip", "-o", "-4", "route", "show", "default")
	if err != nil {
		return "", fmt.Errorf("read default route: %w", err)
	}
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		for i := 0; i+1 < len(fields); i++ {
			if fields[i] == "dev" {
				return fields[i+1], nil
			}
		}
	}
	return "", errors.New("no IPv4 default route; set uplink.interface")
}

func run(ctx context.Context, stdin []byte, cmd ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	ex := exec.CommandContext(ctx, cmd[0], cmd[1:]...)
	if stdin != nil {
		ex.Stdin = bytes.NewReader(stdin)
	}
	out, err := ex.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s: %w: %s", strings.Join(cmd, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}
