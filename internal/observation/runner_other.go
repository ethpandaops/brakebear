//go:build !linux

package observation

import (
	"context"
	"errors"

	"github.com/sirupsen/logrus"
)

// Runner is unavailable outside Linux; disabled observation remains a no-op.
type Runner struct{}

func (*Runner) Stop() {}
func LogStart(_ context.Context, cfg Config, _ logrus.FieldLogger) (*Runner, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if cfg.Enabled {
		return nil, errors.New("network observation requires Linux")
	}
	return nil, nil //nolint:nilnil // Disabled observation creates no runner.
}
