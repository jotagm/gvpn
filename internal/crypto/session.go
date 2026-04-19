package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
)

const (
	NonceSize  = 12
	Overhead   = 16
	PublicSize = 32

	replayWindowSize = 64
)

type Session struct {
	aead cipher.AEAD

	sendMu  sync.Mutex
	sendSeq uint64

	recvMu   sync.Mutex
	recvMax  uint64
	recvSeen uint64
}

type Keypair struct {
	private *ecdh.PrivateKey
	Public  []byte
}

func GenerateKeypair() (*Keypair, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate key: %w", err)
	}
	return &Keypair{
		private: priv,
		Public:  priv.PublicKey().Bytes(),
	}, nil
}

func DeriveSession(kp *Keypair, peerPublicBytes []byte) (*Session, error) {
	curve := ecdh.X25519()
	peerPub, err := curve.NewPublicKey(peerPublicBytes)
	if err != nil {
		return nil, fmt.Errorf("parse peer public key: %w", err)
	}

	shared, err := kp.private.ECDH(peerPub)
	if err != nil {
		return nil, fmt.Errorf("ecdh: %w", err)
	}

	sessionKey := sha256.Sum256(shared)

	block, err := aes.NewCipher(sessionKey[:])
	if err != nil {
		return nil, fmt.Errorf("new cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("new gcm: %w", err)
	}

	return &Session{aead: aead}, nil
}

func (s *Session) Seal(plaintext []byte) ([]byte, error) {
	s.sendMu.Lock()
	seq := s.sendSeq
	s.sendSeq++
	s.sendMu.Unlock()

	nonce := make([]byte, NonceSize)
	binary.BigEndian.PutUint64(nonce[4:], seq)

	ciphertext := s.aead.Seal(nil, nonce, plaintext, nil)
	packet := make([]byte, NonceSize+len(ciphertext))
	copy(packet[:NonceSize], nonce)
	copy(packet[NonceSize:], ciphertext)
	return packet, nil
}

func (s *Session) Open(packet []byte) ([]byte, error) {
	if len(packet) < NonceSize+Overhead {
		return nil, errors.New("packet too short")
	}

	nonce := packet[:NonceSize]
	seq := binary.BigEndian.Uint64(nonce[4:])

	s.recvMu.Lock()
	defer s.recvMu.Unlock()

	if err := s.checkReplayLocked(seq); err != nil {
		return nil, err
	}

	plaintext, err := s.aead.Open(nil, nonce, packet[NonceSize:], nil)
	if err != nil {
		return nil, fmt.Errorf("decrypt: %w", err)
	}

	s.markSeenLocked(seq)
	return plaintext, nil
}

func (s *Session) checkReplayLocked(seq uint64) error {
	if seq+replayWindowSize <= s.recvMax {
		return fmt.Errorf("replay: seq %d too old (window floor %d)", seq, s.recvMax-replayWindowSize)
	}
	if seq <= s.recvMax {
		bit := s.recvMax - seq
		if s.recvSeen&(1<<bit) != 0 {
			return fmt.Errorf("replay: seq %d already seen", seq)
		}
	}
	return nil
}

func (s *Session) markSeenLocked(seq uint64) {
	if seq > s.recvMax {
		shift := seq - s.recvMax
		if shift >= replayWindowSize {
			s.recvSeen = 1
		} else {
			s.recvSeen = (s.recvSeen << shift) | 1
		}
		s.recvMax = seq
	} else {
		bit := s.recvMax - seq
		s.recvSeen |= 1 << bit
	}
}
