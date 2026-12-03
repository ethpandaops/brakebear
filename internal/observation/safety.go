package observation

import (
	"sync"
	"time"

	"github.com/sirupsen/logrus"
)

// Separate from queue locks: warnings never change admission or sampling policy.
// One warning per category per minute bounds outage/churn log volume.
type warningLimiter struct {
	mu   sync.Mutex
	last map[string]time.Time
}

func (l *warningLimiter) warn(log logrus.FieldLogger, message string, err error) {
	l.mu.Lock()
	if l.last == nil {
		l.last = make(map[string]time.Time)
	}
	now := time.Now()
	emit := now.Sub(l.last[message]) >= time.Minute
	if emit {
		l.last[message] = now
	}
	l.mu.Unlock()
	if emit && log != nil {
		log.WithError(err).Warn(message)
	}
}
