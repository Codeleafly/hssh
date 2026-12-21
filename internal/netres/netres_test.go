package netres

import (
	"errors"
	"testing"
	"time"
)

func TestBackoffQualityAndSafeQueue(t *testing.T) {
	bp := DefaultBackoff()
	d0, ok := bp.Delay(0)
	if !ok || d0 <= 0 {
		t.Fatalf("delay(0) = %v, %v", d0, ok)
	}
	if _, ok := bp.Delay(bp.MaxRetries); ok {
		t.Fatal("expected retry limit reached")
	}

	qm := NewQualityMonitor(5)
	qm.RecordRTT(20 * time.Millisecond)
	qm.RecordRTT(30 * time.Millisecond)
	qm.RecordLoss()
	sn := qm.Snapshot()
	if sn.AvgRTT != 25*time.Millisecond || sn.Score <= 0 || sn.Score >= 100 {
		t.Fatalf("unexpected quality snapshot: %+v", sn)
	}

	q := NewSafeQueue(2)
	if err := q.Enqueue(SafeOp{ID: "bad", Safe: false}); !errors.Is(err, ErrUnsafeQueueOp) {
		t.Fatalf("unsafe enqueue = %v, want ErrUnsafeQueueOp", err)
	}
	_ = q.Enqueue(SafeOp{ID: "1", Safe: true})
	_ = q.Enqueue(SafeOp{ID: "2", Safe: true})
	items := q.Drain()
	if len(items) != 2 {
		t.Fatalf("drained = %d, want 2", len(items))
	}
}
