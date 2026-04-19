package transport

import (
	"fmt"
	"log"
	"net"
	"sync"
	"time"

	"github.com/jota/gvpn/internal/crypto"
	"github.com/jota/gvpn/internal/proto"
	"github.com/jota/gvpn/internal/tun"
)

const (
	readBuf          = 2048
	handshakeTimeout = 30 * time.Second
	handshakeRetry   = 1 * time.Second
	handshakeMaxWait = 32 * time.Second
	udpReadDeadline  = 500 * time.Millisecond
)

type Peer struct {
	mu       sync.RWMutex
	addr     *net.UDPAddr
	session  *crypto.Session
	answered bool
}

func (p *Peer) Addr() *net.UDPAddr {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.addr
}

func (p *Peer) SetAddr(a *net.UDPAddr) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.addr = a
}

func (p *Peer) Session() *crypto.Session {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.session
}

func (p *Peer) SetSession(s *crypto.Session) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.session = s
}

func (p *Peer) MarkAnswered() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.answered {
		return false
	}
	p.answered = true
	return true
}

type Tunnel struct {
	conn    *net.UDPConn
	iface   *tun.Interface
	kp      *crypto.Keypair
	peer    *Peer
	doneCh  chan struct{}
	readyCh chan struct{}
	wg      sync.WaitGroup

	readyOnce sync.Once
}

func NewTunnel(conn *net.UDPConn, iface *tun.Interface, kp *crypto.Keypair, peerAddr *net.UDPAddr) *Tunnel {
	return &Tunnel{
		conn:    conn,
		iface:   iface,
		kp:      kp,
		peer:    &Peer{addr: peerAddr},
		doneCh:  make(chan struct{}),
		readyCh: make(chan struct{}),
	}
}

func (t *Tunnel) Ready() <-chan struct{} {
	return t.readyCh
}

func (t *Tunnel) Done() <-chan struct{} {
	return t.doneCh
}

func (t *Tunnel) signalReady() {
	t.readyOnce.Do(func() { close(t.readyCh) })
}

func (t *Tunnel) InitiateHandshake() error {
	addr := t.peer.Addr()
	if addr == nil {
		return fmt.Errorf("peer address not set")
	}
	log.Printf("initiating handshake with %s", addr)
	if err := proto.SendHandshake(t.conn, addr, t.kp.Public); err != nil {
		return fmt.Errorf("send handshake: %w", err)
	}
	return nil
}

func (t *Tunnel) handshakeLoop() {
	defer t.wg.Done()
	backoff := handshakeRetry
	deadline := time.Now().Add(handshakeTimeout)

	for {
		select {
		case <-t.doneCh:
			return
		case <-t.readyCh:
			return
		default:
		}

		if time.Now().After(deadline) {
			log.Printf("handshake timeout after %s", handshakeTimeout)
			return
		}

		if err := t.InitiateHandshake(); err != nil {
			log.Printf("handshake attempt: %v", err)
		}

		timer := time.NewTimer(backoff)
		select {
		case <-t.doneCh:
			timer.Stop()
			return
		case <-t.readyCh:
			timer.Stop()
			return
		case <-timer.C:
		}

		backoff *= 2
		if backoff > handshakeMaxWait {
			backoff = handshakeMaxWait
		}
	}
}

func (t *Tunnel) Run() {
	t.wg.Add(2)
	go t.readFromUDP()
	go t.readFromTUN()

	if t.peer.Addr() != nil {
		t.wg.Add(1)
		go t.handshakeLoop()
	}
}

func (t *Tunnel) Stop() {
	select {
	case <-t.doneCh:
		return
	default:
		close(t.doneCh)
	}
	t.conn.Close()
	t.iface.Close()
	t.wg.Wait()
}

func (t *Tunnel) readFromUDP() {
	defer t.wg.Done()
	buf := make([]byte, readBuf)
	for {
		select {
		case <-t.doneCh:
			return
		default:
		}

		t.conn.SetReadDeadline(time.Now().Add(udpReadDeadline))
		n, addr, err := t.conn.ReadFromUDP(buf)
		if err != nil {
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				continue
			}
			select {
			case <-t.doneCh:
				return
			default:
				log.Printf("udp read error: %v", err)
				continue
			}
		}

		msgType, data, err := proto.ParseMessage(buf[:n])
		if err != nil {
			log.Printf("parse error from %s: %v", addr, err)
			continue
		}

		switch msgType {
		case proto.MsgHandshake:
			t.handleHandshake(addr, data)
		case proto.MsgData:
			t.handleData(addr, data)
		}
	}
}

func (t *Tunnel) handleHandshake(addr *net.UDPAddr, peerPub []byte) {
	if existing := t.peer.Addr(); existing != nil && !udpAddrEqual(existing, addr) && t.peer.Session() != nil {
		log.Printf("ignoring handshake from unexpected peer %s (current: %s)", addr, existing)
		return
	}

	log.Printf("handshake received from %s", addr)

	sess, err := crypto.DeriveSession(t.kp, peerPub)
	if err != nil {
		log.Printf("derive session: %v", err)
		return
	}
	t.peer.SetAddr(addr)
	t.peer.SetSession(sess)
	log.Printf("session established with %s", addr)
	t.signalReady()

	if t.peer.MarkAnswered() {
		if err := proto.SendHandshake(t.conn, addr, t.kp.Public); err != nil {
			log.Printf("send handshake reply: %v", err)
		}
	}
}

func (t *Tunnel) handleData(addr *net.UDPAddr, ciphertext []byte) {
	sess := t.peer.Session()
	if sess == nil {
		log.Printf("data received from %s but no session established, dropping", addr)
		return
	}

	if pa := t.peer.Addr(); pa != nil && !udpAddrEqual(pa, addr) {
		log.Printf("data from unexpected peer %s (current: %s), dropping", addr, pa)
		return
	}

	plaintext, err := sess.Open(ciphertext)
	if err != nil {
		log.Printf("decrypt error from %s: %v", addr, err)
		return
	}

	if _, err := t.iface.Write(plaintext); err != nil {
		log.Printf("tun write error: %v", err)
	}
}

func (t *Tunnel) readFromTUN() {
	defer t.wg.Done()
	buf := make([]byte, readBuf)
	for {
		select {
		case <-t.doneCh:
			return
		default:
		}

		n, err := t.iface.Read(buf)
		if err != nil {
			select {
			case <-t.doneCh:
				return
			default:
				log.Printf("tun read error: %v", err)
				continue
			}
		}

		sess := t.peer.Session()
		addr := t.peer.Addr()
		if sess == nil || addr == nil {
			continue
		}

		ciphertext, err := sess.Seal(buf[:n])
		if err != nil {
			log.Printf("encrypt error: %v", err)
			continue
		}

		if err := proto.SendData(t.conn, addr, ciphertext); err != nil {
			log.Printf("udp write error: %v", err)
		}
	}
}

func udpAddrEqual(a, b *net.UDPAddr) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Port == b.Port && a.IP.Equal(b.IP)
}
