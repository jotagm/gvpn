package main

import (
	"flag"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jota/gvpn/internal/crypto"
	"github.com/jota/gvpn/internal/transport"
	"github.com/jota/gvpn/internal/tun"
)

const connectTimeout = 30 * time.Second

func main() {
	serverAddr := flag.String("server", "127.0.0.1:51820", "server UDP address")
	tunName := flag.String("tun", "gvpn0", "TUN interface name")
	localIP := flag.String("local", "10.0.0.2", "client TUN IP")
	peerIP := flag.String("peer", "10.0.0.1", "server TUN IP")
	mtu := flag.Int("mtu", 1420, "MTU")
	flag.Parse()

	iface, err := tun.New(*tunName)
	if err != nil {
		log.Fatalf("create tun: %v", err)
	}

	if err := iface.Configure(*localIP, *peerIP, *mtu); err != nil {
		iface.Close()
		log.Fatalf("configure tun: %v", err)
	}
	log.Printf("tun interface %s up (%s <-> %s)", iface.Name(), *localIP, *peerIP)

	kp, err := crypto.GenerateKeypair()
	if err != nil {
		log.Fatalf("generate keypair: %v", err)
	}

	serverUDPAddr, err := net.ResolveUDPAddr("udp", *serverAddr)
	if err != nil {
		log.Fatalf("resolve server addr: %v", err)
	}

	localUDPAddr, err := net.ResolveUDPAddr("udp", "0.0.0.0:0")
	if err != nil {
		log.Fatalf("resolve local addr: %v", err)
	}
	conn, err := net.ListenUDP("udp", localUDPAddr)
	if err != nil {
		log.Fatalf("listen udp: %v", err)
	}

	tunnel := transport.NewTunnel(conn, iface, kp, serverUDPAddr)
	tunnel.Run()

	select {
	case <-tunnel.Ready():
		log.Printf("connected to %s — try: ping %s", serverUDPAddr, *peerIP)
	case <-time.After(connectTimeout):
		log.Printf("handshake did not complete in %s, shutting down", connectTimeout)
		tunnel.Stop()
		return
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	log.Println("shutting down")
	tunnel.Stop()
}
