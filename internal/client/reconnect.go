package client

import (
	"context"
	"time"

	"github.com/hssh/hssh/internal/netres"
)

// ReconnectEvent describes a connection lifecycle or network transition event.
type ReconnectEvent struct {
	Attempt        int
	NetworkChanged bool
	Delay          time.Duration
	Err            error
}

// ReconnectLoop repeatedly executes connectFn using exponential backoff with
// crypto/rand jitter and local IP/interface change detection [NETWORK-001/003].
// A network transition resets backoff delay to retry immediately on the new link.
func ReconnectLoop(ctx context.Context, policy netres.BackoffPolicy, connectFn func() error, onEvent func(ReconnectEvent)) error {
	lastNet, _ := netres.NetworkFingerprint()
	attempt := 0

	for {
		err := connectFn()
		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}

		curNet, _ := netres.NetworkFingerprint()
		changed := curNet != "" && lastNet != "" && curNet != lastNet
		if changed {
			lastNet = curNet
			attempt = 0 // Wi-Fi <-> cellular switch: retry promptly
		}

		delay, ok := policy.Delay(attempt)
		if !ok {
			return err
		}
		if changed && delay > 250*time.Millisecond {
			delay = 250 * time.Millisecond
		}
		if onEvent != nil {
			onEvent(ReconnectEvent{
				Attempt:        attempt + 1,
				NetworkChanged: changed,
				Delay:          delay,
				Err:            err,
			})
		}
		attempt++

		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}
