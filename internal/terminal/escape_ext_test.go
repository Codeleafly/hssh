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

func TestEscapeParserCustomKeyDisablesTildeEscapes(t *testing.T) {
	p := NewEscapeParser([]byte{0x1d}) // C-]
	for _, seq := range []string{"~.", "~?", "~#", "~\x1a", "~~"} {
		if fwd, act := p.FilterEvent([]byte(seq)); act != EscapeNone || string(fwd) != seq {
			t.Fatalf("custom key C-]: %q got fwd=%q act=%v, want untouched", seq, fwd, act)
		}
		_, _ = p.FilterEvent([]byte("\r"))
	}
	if fwd, act := p.FilterEvent([]byte{0x1d}); act != EscapeDisconnect || len(fwd) != 0 {
		t.Fatalf("custom key C-] did not disconnect: fwd=%q act=%v", fwd, act)
	}
}
