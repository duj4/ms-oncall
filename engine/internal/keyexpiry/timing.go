// Package keyexpiry defines the common key expiry reminder time windows.
package keyexpiry

import "time"

const (
	ScanInterval = 5 * time.Minute
	SendTimeout  = 30 * time.Second
	MaxAttempts  = 4
)

// Stage returns the current reminder stage and its exclusive closing time.
func Stage(expires, observed time.Time) (stage int, end time.Time) {
	remaining := expires.Sub(observed)
	switch {
	case remaining <= 0 || remaining > 336*time.Hour:
		return 0, time.Time{}
	case remaining > 168*time.Hour:
		return 14, expires.Add(-168 * time.Hour)
	case remaining > 24*time.Hour:
		return 7, expires.Add(-24 * time.Hour)
	default:
		return 1, expires
	}
}

func RetryDelay(attempt int) time.Duration {
	return time.Minute << (attempt - 1)
}
