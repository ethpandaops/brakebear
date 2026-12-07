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
	defer cli.Close()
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
func (c *Controller) Run(ctx context.Context, devs Devices) error {
	cli, err := client.NewClientWithOpts(client.FromEnv, client.WithAPIVersionNegotiation())
	if err != nil {
		return fmt.Errorf("docker client: %w", err)
	}
	c.cli = cli
	defer cli.Close()

	c.devs = devs
	c.tables = detectTables(ctx)
	defer c.cleanup()

	if err := c.reconcile(ctx); err != nil {
		return fmt.Errorf("initial uplink setup: %w", err)
	}
	c.log.WithFields(logrus.Fields{
		"uplink": devs.Uplink, "bridge": devs.Bridge, "iptables": c.tables[false], "upload": c.cfg.UploadRate, "download": c.cfg.DownloadRate,
		"latency": c.cfg.Latency, "jitter": c.cfg.Jitter, "loss": c.cfg.Loss,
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
	ctx, cancel := context.WithTimeout(ctx, reconcileTimeout)
	defer cancel()
	devs, err := resolveDevices(ctx, c.cli, c.cfg)
	if err != nil {
		return err
	}
	if devs != c.devs {
		return fmt.Errorf("devices moved from %+v to %+v", c.devs, devs)
	}
	for _, dev := range []string{devs.Uplink, devs.Bridge} {
		if err := c.checkRoot(ctx, dev); err != nil {
			return err
		}
	}
	if err := c.ensureTree(ctx, devs.Uplink, c.upload); err != nil {
		return err
	}
	if err := c.ensureTree(ctx, devs.Bridge, c.download); err != nil {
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

func (c *Controller) ensureTree(ctx context.Context, dev string, limit *types.Rate) error {
	root, err := run(ctx, nil, "tc", "qdisc", "show", "dev", dev, "root")
	if err != nil {
		return fmt.Errorf("read root qdisc on %s: %w", dev, err)
	}
	switch {
	case strings.Contains(root, "htb "+rootHandle+" root"):
		if c.installed[dev] && c.treeIntact(ctx, dev) {
			return nil
		}
		c.log.WithField("device", dev).Warn("Replacing an incomplete or leftover uplink tree")
		c.removeTree(ctx, dev)
	case !isDefaultRoot(root):
		return foreignRoot(dev, root)
	}
	c.log.WithFields(logrus.Fields{"device": dev, "limit": tcRate(limit.ToBytes() * 8)}).Info("Installing uplink tree")
	for _, cmd := range treeCommands(dev, limit, len(c.cfg.Clients), c.emu) {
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

func (c *Controller) checkRoot(ctx context.Context, dev string) error {
	root, err := run(ctx, nil, "tc", "qdisc", "show", "dev", dev, "root")
	if err != nil {
		return fmt.Errorf("read root qdisc on %s: %w", dev, err)
	}
	if strings.Contains(root, "htb "+rootHandle+" root") || isDefaultRoot(root) {
		return nil
	}
	return foreignRoot(dev, root)
}

func foreignRoot(dev, root string) error {
	return fmt.Errorf("refusing to replace root qdisc on %s that brakebear did not install: %s", dev, strings.TrimSpace(root))
}

func (c *Controller) treeIntact(ctx context.Context, dev string) bool {
	classes, err := run(ctx, nil, "tc", "class", "show", "dev", dev)
	if err != nil {
		return false
	}
	filters, err := run(ctx, nil, "tc", "filter", "show", "dev", dev, "parent", rootHandle)
	if err != nil {
		return false
	}
	qdiscs, err := run(ctx, nil, "tc", "qdisc", "show", "dev", dev)
	if err != nil {
		return false
	}
	for i := range c.cfg.Clients {
		if !strings.Contains(qdiscs, "qdisc "+leafKind(c.emu)+" "+clientLeaf(i)+" parent "+clientClass(i)+" ") {
			return false
		}
	}
	for _, want := range expectedClasses(len(c.cfg.Clients)) {
		if !strings.Contains(classes, "class htb "+want+" ") {
			return false
		}
	}
	for i := range c.cfg.Clients {
		if !strings.Contains(filters, fmt.Sprintf("0x%x/0x%x classid %s", clientMark(i), markMask, clientClass(i))) {
			return false
		}
	}
	return true
}

// A root qdisc with handle 0: is the kernel's default, never one an operator configured.
func isDefaultRoot(show string) bool {
	fields := strings.Fields(show)
	return len(fields) >= 4 && fields[0] == "qdisc" && fields[2] == "0:" && fields[3] == "root"
}

func (c *Controller) ensureMarks(ctx context.Context, addrs []clientAddrs, ipv6 bool) error {
	bin := c.tables[ipv6]
	rules := markRules(c.devs, addrs, ipv6)
	input := restoreInput(rules)
	changed := c.rules[ipv6] != input
	if changed || !c.rulesPresent(ctx, bin, rules) {
		if !changed {
			c.log.WithField("family", bin).Warn("Client mark rules drifted from the expected set; rewriting them")
		}
		if _, err := run(ctx, []byte(input), bin+"-restore", "--noflush"); err != nil {
			return fmt.Errorf("%s-restore: %w", bin, err)
		}
	}
	jumps, err := c.jumpCount(ctx, bin)
	if err != nil {
		return err
	}
	if jumps == 0 {
		if _, err := run(ctx, nil, bin, "-t", "mangle", "-I", "FORWARD", "1", "-j", chainName); err != nil {
			return fmt.Errorf("%s jump: %w", bin, err)
		}
	}
	if changed {
		c.rules[ipv6] = input
		c.log.WithFields(logrus.Fields{"family": bin, "addresses": addrs}).Info("Client marks updated")
	}
	return nil
}

func (c *Controller) jumpCount(ctx context.Context, bin string) (int, error) {
	out, err := run(ctx, nil, bin, "-t", "mangle", "-S", "FORWARD")
	if err != nil {
		return 0, fmt.Errorf("%s list FORWARD: %w", bin, err)
	}
	return strings.Count(out, "-A FORWARD -j "+chainName+"\n"), nil
}

func (c *Controller) rulesPresent(ctx context.Context, bin string, rules [][]string) bool {
	out, err := run(ctx, nil, bin, "-t", "mangle", "-S", chainName)
	if err != nil {
		return false
	}
	if strings.Count(out, "-A "+chainName+" ") != len(rules) {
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
		c.log.WithError(err).WithField("device", dev).Error("Removing uplink tree failed")
	}
	delete(c.installed, dev)
}

func (c *Controller) cleanup() {
	ctx, cancel := context.WithTimeout(context.Background(), 3*commandTimeout)
	defer cancel()
	for _, dev := range []string{c.devs.Uplink, c.devs.Bridge} {
		if dev != "" {
			c.removeTree(ctx, dev)
		}
	}
	clean := true
	for _, bin := range c.tables {
		for jumps, err := c.jumpCount(ctx, bin); err == nil && jumps > 0; jumps-- {
			if _, err := run(ctx, nil, bin, "-t", "mangle", "-D", "FORWARD", "-j", chainName); err != nil {
				c.log.WithError(err).Error("Removing mark jump failed")
				clean = false
				break
			}
		}
		if _, err := run(ctx, nil, bin, "-t", "mangle", "-S", chainName); err != nil {
			continue
		}
		for _, args := range [][]string{{"-F", chainName}, {"-X", chainName}} {
			if _, err := run(ctx, nil, append([]string{bin, "-t", "mangle"}, args...)...); err != nil {
				c.log.WithError(err).Error("Removing mark chain failed")
				clean = false
			}
		}
	}
	if clean {
		c.log.Info("Uplink shaping removed")
	}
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
