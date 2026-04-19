package main

import (
	"flag"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/jota/gvpn/internal/crypto"
	"github.com/jota/gvpn/internal/transport"
	"github.com/jota/gvpn/internal/tun"
)

func main() {
	listenAddr := flag.String("listen", ":51820", "UDP listen address")
	tunName := flag.String("tun", "gvpn0", "TUN interface name")
	localIP := flag.String("local", "10.0.0.1", "server TUN IP")
	peerIP := flag.String("peer", "10.0.0.2", "client TUN IP")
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

	udpAddr, err := net.ResolveUDPAddr("udp", *listenAddr)
	if err != nil {
		log.Fatalf("resolve addr: %v", err)
	}
	conn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		log.Fatalf("listen udp: %v", err)
	}
	log.Printf("listening on %s", *listenAddr)

	tunnel := transport.NewTunnel(conn, iface, kp, nil)
	tunnel.Run()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	log.Println("shutting down")
	tunnel.Stop()
}
