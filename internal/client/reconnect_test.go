package client

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/hssh/hssh/internal/netres"
)

func TestReconnectLoopRetriesUntilSuccess(t *testing.T) {
	attempts := 0
	var seen []ReconnectEvent
	policy := netres.BackoffPolicy{
		Base:       10 * time.Millisecond,
		Max:        30 * time.Millisecond,
		MaxRetries: 5,
		Jitter:     0.1,
	}
	err := ReconnectLoop(context.Background(), policy, func() error {
		attempts++
		if attempts < 3 {
			return errors.New("temporary drop")
		}
		return nil
	}, func(ev ReconnectEvent) {
		seen = append(seen, ev)
	})
	if err != nil {
		t.Fatalf("ReconnectLoop: %v", err)
	}
	if attempts != 3 || len(seen) != 2 {
		t.Fatalf("attempts=%d events=%d, want 3 and 2", attempts, len(seen))
	}
}
