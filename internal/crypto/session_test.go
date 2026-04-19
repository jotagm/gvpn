package crypto

import (
	"bytes"
	"testing"
)

func newPair(t *testing.T) (*Session, *Session) {
	t.Helper()

	a, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("keypair a: %v", err)
	}
	b, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("keypair b: %v", err)
	}

	sa, err := DeriveSession(a, b.Public)
	if err != nil {
		t.Fatalf("derive a: %v", err)
	}
	sb, err := DeriveSession(b, a.Public)
	if err != nil {
		t.Fatalf("derive b: %v", err)
	}
	return sa, sb
}

func TestRoundTrip(t *testing.T) {
	sa, sb := newPair(t)
	msg := []byte("hello vpn world")

	ct, err := sa.Seal(msg)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	pt, err := sb.Open(ct)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if !bytes.Equal(pt, msg) {
		t.Fatalf("mismatch: got %q, want %q", pt, msg)
	}
}

func TestReplayExact(t *testing.T) {
	sa, sb := newPair(t)
	ct, err := sa.Seal([]byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sb.Open(ct); err != nil {
		t.Fatalf("first open: %v", err)
	}
	if _, err := sb.Open(ct); err == nil {
		t.Fatalf("expected replay error on second open")
	}
}

func TestOutOfOrderInsideWindow(t *testing.T) {
	sa, sb := newPair(t)

	packets := make([][]byte, 10)
	for i := range packets {
		p, err := sa.Seal([]byte{byte(i)})
		if err != nil {
			t.Fatal(err)
		}
		packets[i] = p
	}

	order := []int{5, 3, 0, 9, 7, 1, 2, 4, 6, 8}
	for _, idx := range order {
		if _, err := sb.Open(packets[idx]); err != nil {
			t.Fatalf("seq %d: %v", idx, err)
		}
	}
}

func TestReplayOutOfWindow(t *testing.T) {
	sa, sb := newPair(t)

	old, err := sa.Seal([]byte("old"))
	if err != nil {
		t.Fatal(err)
	}

	for i := 0; i < int(replayWindowSize)+5; i++ {
		p, err := sa.Seal([]byte("x"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := sb.Open(p); err != nil {
			t.Fatalf("fill seq %d: %v", i, err)
		}
	}

	if _, err := sb.Open(old); err == nil {
		t.Fatalf("expected replay error for out-of-window packet")
	}
}

func TestTamperDetection(t *testing.T) {
	sa, sb := newPair(t)
	ct, err := sa.Seal([]byte("tamper me"))
	if err != nil {
		t.Fatal(err)
	}
	ct[len(ct)-1] ^= 0xFF
	if _, err := sb.Open(ct); err == nil {
		t.Fatalf("expected auth failure on tampered ciphertext")
	}
}

func TestWrongKeyFails(t *testing.T) {
	sa, _ := newPair(t)
	other, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	eve, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	wrong, err := DeriveSession(other, eve.Public)
	if err != nil {
		t.Fatal(err)
	}

	ct, err := sa.Seal([]byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wrong.Open(ct); err == nil {
		t.Fatalf("expected decryption failure with wrong key")
	}
}
