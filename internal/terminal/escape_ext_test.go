package terminal

import "testing"

func TestEscapeParserExtendedTildeEvents(t *testing.T) {
	p := NewEscapeParser()

	if fwd, act := p.FilterEvent([]byte("~?")); act != EscapeHelp || len(fwd) != 0 {
		t.Fatalf("~? got fwd=%q act=%v", fwd, act)
	}
	if fwd, act := p.FilterEvent([]byte("~\x1a")); act != EscapeSuspend || len(fwd) != 0 {
		t.Fatalf("~^Z got fwd=%q act=%v", fwd, act)
	}
	if fwd, act := p.FilterEvent([]byte("~#")); act != EscapeListForwards || len(fwd) != 0 {
		t.Fatalf("~# got fwd=%q act=%v", fwd, act)
	}
	if fwd, act := p.FilterEvent([]byte("~~hi")); act != EscapeNone || string(fwd) != "~hi" {
		t.Fatalf("~~hi got fwd=%q act=%v", fwd, act)
	}
	// Reset to line start and test split "~" + "."
	_, _ = p.FilterEvent([]byte("\r"))
	if fwd, act := p.FilterEvent([]byte("~")); act != EscapeNone || len(fwd) != 0 {
		t.Fatalf("split ~ got fwd=%q act=%v", fwd, act)
	}
	if fwd, act := p.FilterEvent([]byte(".")); act != EscapeDisconnect || len(fwd) != 0 {
		t.Fatalf("split . got fwd=%q act=%v", fwd, act)
	}
}
