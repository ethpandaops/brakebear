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

	cerrdefs "github.com/containerd/errdefs"
	"github.com/docker/docker/api/types/events"
	"github.com/docker/docker/api/types/filters"
	"github.com/docker/docker/api/types/network"
	"github.com/docker/docker/client"
	"github.com/sirupsen/logrus"

	"github.com/ethpandaops/brakebear/internal/types"
)

const (
	commandTimeout   = 10 * time.Second
	reconcileTimeout = 30 * time.Second
	cleanupTimeout   = 20 * time.Second
	logDevice        = "device"
	retryDelay       = 2 * time.Second
	debounce         = 200 * time.Millisecond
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
	devs      Devices
	rules     map[bool]string
	installed map[string]bool
	tables    map[bool]string
	chains    map[bool]bool
	emu       *emulation
}

func New(cfg Config, log logrus.FieldLogger) (*Controller, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	upload, _ := types.ParseRate(cfg.UploadRate)
	download, _ := types.ParseRate(cfg.DownloadRate)
	interval, _ := cfg.reconcileInterval()
	emu, _ := cfg.emulation()
	return &Controller{
		emu:       emu,
		cfg:       cfg,
		log:       log.WithField("package", "uplink"),
		upload:    upload,
		download:  download,
		interval:  interval,
		rules:     map[bool]string{},
		installed: map[string]bool{},
		chains:    map[bool]bool{},
	}, nil
}

// Devices are the host interfaces the uplink trees live on, and the name of
// the Docker network whose bridge carries the clients' downloads.
type Devices struct {
	Uplink  string
	Bridge  string
	Network string
}

// ResolveDevices finds the uplink interface and the bridge of the configured
// Docker network.
func ResolveDevices(ctx context.Context, cfg Config) (Devices, error) {
	cli, err := client.NewClientWithOpts(client.FromEnv, client.WithAPIVersionNegotiation())
	if err != nil {
		return Devices{}, fmt.Errorf("docker client: %w", err)
	}
	defer func() { _ = cli.Close() }()
	ctx, cancel := context.WithTimeout(ctx, reconcileTimeout)
	defer cancel()
	return resolveDevices(ctx, cli, cfg)
}

func resolveDevices(ctx context.Context, cli *client.Client, cfg Config) (Devices, error) {
	devs := Devices{Uplink: cfg.Interface}
	if devs.Uplink == "" {
		var err error
		if devs.Uplink, err = defaultRouteInterface(ctx); err != nil {
			return Devices{}, err
		}
	}
	nw, err := cli.NetworkInspect(ctx, cfg.Network, network.InspectOptions{})
	if err != nil {
		return Devices{}, fmt.Errorf("inspect network %s: %w", cfg.Network, err)
	}
	if nw.Driver != "bridge" {
		return Devices{}, fmt.Errorf("network %s uses driver %q; uplink shaping needs a bridge network", cfg.Network, nw.Driver)
	}
	devs.Network = nw.Name
	devs.Bridge = nw.Options["com.docker.network.bridge.name"]
	if devs.Bridge == "" {
		if len(nw.ID) < 12 {
			return Devices{}, fmt.Errorf("network %s has no bridge device", cfg.Network)
		}
		devs.Bridge = "br-" + nw.ID[:12]
	}
	if devs.Bridge == devs.Uplink {
		return Devices{}, fmt.Errorf("uplink %s is the network's own bridge", devs.Uplink)
	}
	return devs, nil
}

// Run blocks until ctx is cancelled. It returns an error when shaping can no
// longer be kept in place, including when the uplink or the network's bridge
// changes, so that a restart rebuilds everything from scratch.
func (c *Controller) Run(ctx context.Context, devs Devices) (retErr error) {
	cli, err := client.NewClientWithOpts(client.FromEnv, client.WithAPIVersionNegotiation())
	if err != nil {
		return fmt.Errorf("docker client: %w", err)
	}
	c.cli = cli
	defer func() { _ = cli.Close() }()

	c.devs = devs
	c.tables = detectTables(ctx)
	defer func() {
		if err := c.cleanup(ctx); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("uplink cleanup: %w", err))
		}
	}()

	if err := c.reconcile(ctx); err != nil {
		return fmt.Errorf("initial uplink setup: %w", err)
	}
	fields := logrus.Fields{
		"uplink": devs.Uplink, "bridge": devs.Bridge, "iptables": c.tables[false], "upload": c.cfg.UploadRate, "download": c.cfg.DownloadRate,
	}
	for k, v := range map[string]string{"latency": c.cfg.Latency, "jitter": c.cfg.Jitter, "loss": c.cfg.Loss} {
		if v != "" {
			fields[k] = v
		}
	}
	c.log.WithFields(fields).Info("Uplink shaping active")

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
	ctx, cancel := context.WithTimeout(ctx, reconcileTimeout)
	defer cancel()
	devs, err := resolveDevices(ctx, c.cli, c.cfg)
	if err != nil {
		return err
	}
	if devs != c.devs {
		return fmt.Errorf("devices moved from %+v to %+v", c.devs, devs)
	}
	states := map[string]tcState{}
	for _, dev := range []string{devs.Uplink, devs.Bridge} {
		st, err := readState(dev)
		if err != nil {
			return err
		}
		if owner, desc := st.owner(); owner == rootForeign {
			return fmt.Errorf("refusing to replace qdiscs on %s that brakebear did not install: %s", dev, desc)
		}
		states[dev] = st
	}
	if err := c.ensureTree(ctx, devs.Uplink, c.upload, states[devs.Uplink]); err != nil {
		return err
	}
	if err := c.ensureTree(ctx, devs.Bridge, c.download, states[devs.Bridge]); err != nil {
		return err
	}
	addrs, err := c.clientAddrs(ctx)
	if err != nil {
		return err
	}
	for _, ipv6 := range []bool{false, true} {
		if err := c.ensureMarks(ctx, addrs, ipv6); err != nil {
			return err
		}
	}
	return nil
}

func (c *Controller) clientAddrs(ctx context.Context) ([]clientAddrs, error) {
	out := make([]clientAddrs, len(c.cfg.Clients))
	for i, cl := range c.cfg.Clients {
		info, err := c.cli.ContainerInspect(ctx, cl.Name)
		if cerrdefs.IsNotFound(err) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("inspect client %s: %w", cl.Name, err)
		}
		if info.State == nil || !info.State.Running || info.NetworkSettings == nil {
			continue
		}
		if ep := info.NetworkSettings.Networks[c.devs.Network]; ep != nil {
			out[i] = clientAddrs{IPv4: ep.IPAddress, IPv6: ep.GlobalIPv6Address}
		}
	}
	return out, nil
}

func (c *Controller) ensureTree(ctx context.Context, dev string, limit *types.Rate, st tcState) error {
	bits := limit.ToBytes() * 8
	if owner, _ := st.owner(); owner == rootOurs {
		problems := st.problems(bits, len(c.cfg.Clients), c.emu)
		if c.installed[dev] && len(problems) == 0 {
			return nil
		}
		reason := "was left by an earlier run"
		if c.installed[dev] {
			reason = "drifted"
		}
		c.log.WithFields(logrus.Fields{logDevice: dev, "problems": problems}).Warn("Replacing an uplink tree that " + reason)
		if err := c.removeTree(ctx, dev); err != nil {
			return err
		}
	}
	c.log.WithFields(logrus.Fields{logDevice: dev, "limit": tcRate(bits)}).Info("Installing uplink tree")
	for _, cmd := range treeCommands(dev, limit, len(c.cfg.Clients), c.emu) {
		if _, err := run(ctx, nil, cmd...); err != nil {
			if strings.Contains(strings.Join(cmd, " "), "root handle "+rootHandle) {
				return fmt.Errorf("install tree on %s: %w", dev, err)
			}
			return errors.Join(fmt.Errorf("install tree on %s: %w", dev, err), c.removeTree(context.WithoutCancel(ctx), dev))
		}
	}
	for i, cl := range c.cfg.Clients {
		c.log.WithFields(logrus.Fields{logDevice: dev, "class": clientClass(i), "client": cl.Name}).Info("Client lane")
	}
	c.installed[dev] = true
	return nil
}

func (c *Controller) ensureMarks(ctx context.Context, addrs []clientAddrs, ipv6 bool) error {
	bin := c.tables[ipv6]
	rules := markRules(c.devs, addrs, ipv6)
	input := restoreInput(rules)
	table, err := mangle(ctx, bin)
	if err != nil {
		return err
	}
	c.chains[ipv6] = true
	changed := c.rules[ipv6] != input
	if changed || !c.rulesPresent(ctx, bin, table, rules) {
		if !changed {
			c.log.WithField("family", bin).Warn("Client mark rules drifted from the expected set; rewriting them")
		}
		if _, err := run(ctx, []byte(input), bin+"-restore", "-w", "--noflush"); err != nil {
			return fmt.Errorf("%s-restore: %w", bin, err)
		}
	}
	if jumpCount(table) == 0 {
		if _, err := run(ctx, nil, bin, "-w", "-t", "mangle", "-I", "FORWARD", "1", "-j", chainName); err != nil {
			return fmt.Errorf("%s jump: %w", bin, err)
		}
	}
	if changed {
		c.rules[ipv6] = input
		c.log.WithFields(logrus.Fields{"family": bin, "addresses": addrs}).Info("Client marks updated")
	}
	return nil
}

func mangle(ctx context.Context, bin string) (string, error) {
	out, err := run(ctx, nil, bin, "-w", "-t", "mangle", "-S")
	if err != nil {
		return "", fmt.Errorf("%s list mangle: %w", bin, err)
	}
	return out, nil
}

func jumpCount(table string) int {
	return strings.Count(table, "-A FORWARD -j "+chainName+"\n")
}

func chainExists(table string) bool {
	return strings.Contains(table, "-N "+chainName+"\n")
}

func (c *Controller) rulesPresent(ctx context.Context, bin, table string, rules [][]string) bool {
	if !chainExists(table) || strings.Count(table, "-A "+chainName+" ") != len(rules) {
		return false
	}
	for _, r := range rules {
		if _, err := run(ctx, nil, append([]string{bin, "-w", "-t", "mangle", "-C", chainName}, r...)...); err != nil {
			return false
		}
	}
	return true
}

// removeTree deletes the device's root only while it is still brakebear's
// b0: HTB; the handle in the delete makes the kernel refuse any other root.
func (c *Controller) removeTree(ctx context.Context, dev string) error {
	st, err := readState(dev)
	if err != nil {
		return err
	}
	if owner, _ := st.owner(); owner != rootOurs {
		delete(c.installed, dev)
		return nil
	}
	if _, err := run(ctx, nil, "tc", "qdisc", "del", "dev", dev, "root", "handle", rootHandle); err != nil {
		return fmt.Errorf("remove uplink tree on %s: %w", dev, err)
	}
	delete(c.installed, dev)
	return nil
}

// cleanup removes only what this run installed, and verifies it is gone.
func (c *Controller) cleanup(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	defer cancel()
	var errs []error
	touched := false
	for _, dev := range []string{c.devs.Uplink, c.devs.Bridge} {
		if c.installed[dev] {
			touched = true
			errs = append(errs, c.removeTree(ctx, dev))
		}
	}
	for ipv6, bin := range c.tables {
		if c.chains[ipv6] {
			touched = true
			errs = append(errs, removeChain(ctx, bin))
		}
	}
	if !touched {
		return nil
	}
	if err := errors.Join(errs...); err != nil {
		c.log.WithError(err).Error("Uplink shaping not fully removed")
		return err
	}
	c.log.Info("Uplink shaping removed")
	return nil
}

func removeChain(ctx context.Context, bin string) error {
	table, err := mangle(ctx, bin)
	if err != nil {
		return err
	}
	for range jumpCount(table) {
		if _, err := run(ctx, nil, bin, "-w", "-t", "mangle", "-D", "FORWARD", "-j", chainName); err != nil {
			return fmt.Errorf("%s remove jump: %w", bin, err)
		}
	}
	if chainExists(table) {
		for _, args := range [][]string{{"-F", chainName}, {"-X", chainName}} {
			if _, err := run(ctx, nil, append([]string{bin, "-w", "-t", "mangle"}, args...)...); err != nil {
				return fmt.Errorf("%s remove chain: %w", bin, err)
			}
		}
	}
	if table, err = mangle(ctx, bin); err != nil {
		return err
	}
	if jumpCount(table) > 0 || chainExists(table) {
		return fmt.Errorf("%s still has %s after cleanup", bin, chainName)
	}
	return nil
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
	ex := exec.CommandContext(ctx, cmd[0], cmd[1:]...) //nolint:gosec // Callers pass fixed tc and iptables binaries.
	if stdin != nil {
		ex.Stdin = bytes.NewReader(stdin)
	}
	out, err := ex.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s: %w: %s", strings.Join(cmd, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}
