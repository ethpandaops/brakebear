package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/sirupsen/logrus"
	"github.com/spf13/cobra"

	"github.com/ethpandaops/brakebear/internal/config"
	"github.com/ethpandaops/brakebear/internal/observation"
	"github.com/ethpandaops/brakebear/internal/service"
	"github.com/ethpandaops/brakebear/internal/uplink"
)

var runCmd = &cobra.Command{ //nolint:gochecknoglobals
	Use:   "run",
	Short: "Run BrakeBear daemon",
	Long:  `Start BrakeBear daemon to monitor Docker containers and apply network limits.`,
	RunE:  runBrakeBear,

	SilenceUsage:  true,
	SilenceErrors: true,
}

func init() { //nolint:gochecknoinits
	rootCmd.AddCommand(runCmd)
}

func resolveUplink(ctx context.Context, cfg *config.Config) (uplink.Devices, error) {
	if !cfg.Uplink.Enabled {
		return uplink.Devices{}, nil
	}
	devices, err := uplink.ResolveDevices(ctx, cfg.Uplink)
	if err != nil {
		return uplink.Devices{}, fmt.Errorf("uplink devices: %w", err)
	}
	if cfg.Observation.Enabled {
		cfg.Observation.HostInterfaces = append(cfg.Observation.HostInterfaces, devices.Uplink, devices.Bridge)
		cfg.Observation.TCLabels = uplink.TCLabels(cfg.Uplink, devices)
	}
	return devices, nil
}

func startUplink(ctx context.Context, cancel context.CancelFunc, cfg uplink.Config, devices uplink.Devices) (func() error, error) {
	controller, err := uplink.New(cfg, logrus.StandardLogger())
	if err != nil {
		return nil, fmt.Errorf("uplink config: %w", err)
	}
	done := make(chan error, 1)
	go func() {
		done <- controller.Run(ctx, devices)
		cancel()
	}()
	return func() error { return <-done }, nil
}

// runBrakeBear is the main daemon logic
func runBrakeBear(cmd *cobra.Command, args []string) (retErr error) {
	logrus.Info("Starting BrakeBear daemon")

	// Determine config file path
	configPath := cfgFile
	if configPath == "" {
		configPath = "brakebear.yaml"
	}

	// Load configuration
	cfg, err := config.LoadConfig(configPath)
	if err != nil {
		return fmt.Errorf("failed to load configuration: %w", err)
	}

	logrus.WithFields(logrus.Fields{
		"log_level":       cfg.LogLevel,
		"container_count": len(cfg.DockerContainers),
	}).Info("Configuration loaded")

	// Create context for graceful shutdown
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Handle signals for graceful shutdown
	go handleSignals(cancel)

	devices, err := resolveUplink(ctx, cfg)
	if err != nil {
		return err
	}

	// Collect-only returns before even constructing a shaping service: every
	// cleanup/reload/controller path remains unreachable.
	var observer *observation.Runner
	err = cfg.ObservationError
	if err == nil {
		observer, err = observation.LogStart(ctx, cfg.Observation, logrus.StandardLogger())
	}
	if err != nil {
		if cfg.Observation.CollectOnly {
			return fmt.Errorf("start observations: %w", err)
		}
		logrus.WithError(err).Warn("Observation unavailable; shaping continues")
	}
	if observer != nil {
		defer observer.Stop()
	}
	if cfg.Observation.CollectOnly {
		<-ctx.Done()
		return nil
	}

	if cfg.Uplink.Enabled {
		wait, err := startUplink(ctx, cancel, cfg.Uplink, devices)
		if err != nil {
			return err
		}
		defer func() {
			cancel()
			if err := wait(); err != nil && retErr == nil {
				retErr = fmt.Errorf("uplink shaping: %w", err)
			}
		}()
	}
	return runContainers(ctx, cfg)
}

// handleSignals handles OS signals for graceful shutdown
func handleSignals(cancel context.CancelFunc) {
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	sig := <-sigCh
	logrus.WithField("signal", sig.String()).Info("Received shutdown signal")

	// Cancel the context to trigger graceful shutdown
	cancel()
}

func runContainers(ctx context.Context, cfg *config.Config) error {
	if len(cfg.DockerContainers) == 0 {
		<-ctx.Done()
		return nil
	}

	// Create and start the BrakeBear service
	brakebearService := service.NewService(cfg, logrus.WithField("package", "service"))
	if brakebearService == nil {
		return errors.New("failed to create BrakeBear service")
	}

	logrus.Info("BrakeBear daemon started successfully")

	// Start the service
	if err := brakebearService.Start(ctx); err != nil {
		return fmt.Errorf("failed to start BrakeBear service: %w", err)
	}

	// Block until context is cancelled (shutdown signal received)
	<-ctx.Done()
	logrus.Info("Shutdown signal received, stopping BrakeBear daemon")

	// Gracefully stop the service
	if err := brakebearService.Stop(); err != nil {
		logrus.WithError(err).Error("Error during service shutdown")
		return fmt.Errorf("failed to stop BrakeBear service: %w", err)
	}

	logrus.Info("BrakeBear daemon stopped gracefully")
	return nil
}
