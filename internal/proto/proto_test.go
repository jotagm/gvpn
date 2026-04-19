package proto

import (
	"bytes"
	"net"
	"testing"
	"time"
)

func udpPair(t *testing.T) (*net.UDPConn, *net.UDPConn, *net.UDPAddr) {
	t.Helper()
	la, err := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	a, err := net.ListenUDP("udp", la)
	if err != nil {
		t.Fatal(err)
	}
	lb, err := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	if err != nil {
		a.Close()
		t.Fatal(err)
	}
	b, err := net.ListenUDP("udp", lb)
	if err != nil {
		a.Close()
		t.Fatal(err)
	}

	addrB := b.LocalAddr().(*net.UDPAddr)
	return a, b, addrB
}

func TestHandshakeRoundTrip(t *testing.T) {
	a, b, addrB := udpPair(t)
	defer a.Close()
	defer b.Close()

	pub := bytes.Repeat([]byte{0xAB}, 32)
	if err := SendHandshake(a, addrB, pub); err != nil {
		t.Fatal(err)
	}

	b.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, MaxPacket)
	n, _, err := b.ReadFromUDP(buf)
	if err != nil {
		t.Fatal(err)
	}

	mt, data, err := ParseMessage(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	if mt != MsgHandshake {
		t.Fatalf("expected handshake, got 0x%x", mt)
	}
	if !bytes.Equal(data, pub) {
		t.Fatalf("pub mismatch")
	}
}

func TestDataRoundTrip(t *testing.T) {
	a, b, addrB := udpPair(t)
	defer a.Close()
	defer b.Close()

	payload := []byte("some encrypted blob here")
	if err := SendData(a, addrB, payload); err != nil {
		t.Fatal(err)
	}

	b.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, MaxPacket)
	n, _, err := b.ReadFromUDP(buf)
	if err != nil {
		t.Fatal(err)
	}

	mt, data, err := ParseMessage(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	if mt != MsgData {
		t.Fatalf("expected data, got 0x%x", mt)
	}
	if !bytes.Equal(data, payload) {
		t.Fatalf("payload mismatch")
	}
}

func TestParseErrors(t *testing.T) {
	cases := []struct {
		name string
		buf  []byte
	}{
		{"empty", []byte{}},
		{"wrong version", []byte{0xFF, MsgHandshake}},
		{"short handshake", []byte{Version, MsgHandshake, 0x01, 0x02}},
		{"short data header", []byte{Version, MsgData, 0x00}},
		{"unknown type", []byte{Version, 0x99}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, _, err := ParseMessage(c.buf); err == nil {
				t.Fatalf("expected error")
			}
		})
	}
}

func TestDataLengthMismatch(t *testing.T) {
	buf := []byte{Version, MsgData, 0x00, 0x10, 0xAA, 0xBB}
	if _, _, err := ParseMessage(buf); err == nil {
		t.Fatalf("expected length mismatch error")
	}
}
