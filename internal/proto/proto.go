package proto

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
)

const (
	Version      = byte(0x01)
	MsgHandshake = byte(0x01)
	MsgData      = byte(0x02)
	MaxPacket    = 1500
	handshakeLen = 32
)

type HandshakeMsg struct {
	PublicKey [32]byte
}

type DataMsg struct {
	Payload []byte
}

func SendHandshake(conn *net.UDPConn, addr *net.UDPAddr, pubKey []byte) error {
	if len(pubKey) != handshakeLen {
		return fmt.Errorf("pubkey must be %d bytes, got %d", handshakeLen, len(pubKey))
	}
	buf := make([]byte, 2+handshakeLen)
	buf[0] = Version
	buf[1] = MsgHandshake
	copy(buf[2:], pubKey)
	_, err := conn.WriteToUDP(buf, addr)
	return err
}

func SendData(conn *net.UDPConn, addr *net.UDPAddr, payload []byte) error {
	if len(payload) > MaxPacket {
		return fmt.Errorf("payload too large: %d", len(payload))
	}
	buf := make([]byte, 2+2+len(payload))
	buf[0] = Version
	buf[1] = MsgData
	binary.BigEndian.PutUint16(buf[2:4], uint16(len(payload)))
	copy(buf[4:], payload)
	_, err := conn.WriteToUDP(buf, addr)
	return err
}

func ParseMessage(buf []byte) (msgType byte, data []byte, err error) {
	if len(buf) < 2 {
		return 0, nil, errors.New("empty message")
	}
	if buf[0] != Version {
		return 0, nil, fmt.Errorf("unknown protocol version: 0x%x", buf[0])
	}
	msgType = buf[1]
	switch msgType {
	case MsgHandshake:
		if len(buf) < 2+handshakeLen {
			return 0, nil, errors.New("handshake too short")
		}
		return msgType, buf[2 : 2+handshakeLen], nil
	case MsgData:
		if len(buf) < 4 {
			return 0, nil, errors.New("data msg too short")
		}
		length := binary.BigEndian.Uint16(buf[2:4])
		if int(length) > len(buf)-4 {
			return 0, nil, fmt.Errorf("data length mismatch: want %d, have %d", length, len(buf)-4)
		}
		return msgType, buf[4 : 4+length], nil
	default:
		return 0, nil, fmt.Errorf("unknown message type: 0x%x", msgType)
	}
}
