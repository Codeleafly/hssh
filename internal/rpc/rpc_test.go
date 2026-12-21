package rpc

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func TestRPCDispatchAuthzAndErrors(t *testing.T) {
	reg := NewRegistry(func(_ context.Context, method string) error {
		if method == "admin.wipe" {
			return errors.New("denied")
		}
		return nil
	}, 2*time.Second)

	reg.Register("math.add", func(_ context.Context, params json.RawMessage) (any, error) {
		var in struct{ A, B int }
		if err := json.Unmarshal(params, &in); err != nil {
			return nil, err
		}
		return map[string]int{"sum": in.A + in.B}, nil
	})

	resp := reg.Dispatch(context.Background(), Request{
		ID:     "1",
		Method: "math.add",
		Params: json.RawMessage(`{"A":4,"B":7}`),
	})
	if !resp.OK || string(resp.Result) != `{"sum":11}` {
		t.Fatalf("unexpected resp: %+v", resp)
	}
	denied := reg.Dispatch(context.Background(), Request{ID: "2", Method: "admin.wipe"})
	if denied.OK || denied.Error == nil || denied.Error.Code != "unauthorized" {
		t.Fatalf("expected unauthorized, got %+v", denied)
	}
	missing := reg.Dispatch(context.Background(), Request{ID: "3", Method: "nope"})
	if missing.OK || missing.Error.Code != "not_found" {
		t.Fatalf("expected not_found, got %+v", missing)
	}
}
