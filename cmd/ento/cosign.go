package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"time"

	"entowire.com/ento/internal/cosign"
)

// cosignCmd runs a network's co-signer (package cosign, 0.67): ento cosign run | key.
func cosignCmd(ctx context.Context, args []string) error {
	cmd, args := sub(args)
	fs := flag.NewFlagSet("cosign "+cmd, flag.ExitOnError)
	dir := fs.String("state-dir", "/var/lib/ento/cosign", "where the co-signer keeps its key, made there on first start and never anywhere else (constitution 8.7), and the last rights it signed")
	network := fs.String("network", "", "the network's name in its signed rights: its record domain (the control nodes' --record-domain), or its range when it has none")
	listen := fs.String("listen", "", "address:port to serve on (run): only its network's control nodes should reach it")
	enforce := fs.Bool("enforce", false, "refuse to sign rights in which a change is not signed by whom it should be (constitution 8.4); without it (shadow), sign them all the same and log what was not")
	peers := fs.String("peers", "", "every co-signer's key of the network, this one's too, comma-separated (ento cosign key): one that was down catches up with the rights a majority of them signed")
	address := fs.String("address", "", "its address in the network (0.72; constitution 8.6): it is then a node of it, its devices' tunnels with it ending on --wireguard-port")
	wgPort := fs.Int("wireguard-port", 0, "the UDP port its tunnels with the network's devices listen on (with --address)")
	wireguard := fs.Bool("wireguard", false, "key: its WireGuard public key instead (made on first use, like its signing key)")
	fs.Parse(args)
	switch cmd {
	case "run":
		if *listen == "" {
			return errors.New("cosign run: --listen address:port")
		}
		s, err := cosign.Open(*dir, *network, log.Printf)
		if err != nil {
			return err
		}
		s.SetPeers(splitList(*peers))
		s.Enforce(*enforce)
		ln, err := net.Listen("tcp", *listen)
		if err != nil {
			return err
		}
		if *address != "" {
			addr, err := netip.ParseAddr(*address)
			if err != nil || !addr.Is4() || *wgPort <= 0 {
				return errors.New("cosign run: --address needs an IPv4 address and --wireguard-port a port")
			}
			node, err := s.StartNode(addr, *wgPort)
			if err != nil {
				return fmt.Errorf("cosign run: its tunnel: %w", err)
			}
			defer node.Close()
			wg, _ := s.WireGuardKey()
			log.Printf("co-signer of %s: a node at %s, WireGuard on port %d, wireguard %s", *network, addr, *wgPort, wg)
			go func() {
				if err := node.Serve(ctx); err != nil {
					log.Printf("co-signer of %s: its devices' questions: %v", *network, err)
				}
			}()
		}
		log.Printf("co-signer of %s on %s, key %s", *network, ln.Addr(), s.PublicKey())
		srv := &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second}
		go func() {
			<-ctx.Done()
			srv.Close()
		}()
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	case "key":
		s, err := cosign.Open(*dir, *network, func(string, ...any) {})
		if err != nil {
			return err
		}
		if *wireguard {
			wg, err := s.WireGuardKey()
			if err != nil {
				return err
			}
			fmt.Println(wg)
			return nil
		}
		fmt.Println(s.PublicKey())
		return nil
	default:
		return errors.New("usage: ento cosign run --network NAME --listen ADDR:PORT [--peers KEY,...] [--enforce] [--address IP --wireguard-port PORT] [--state-dir DIR] | key --network NAME [--wireguard] [--state-dir DIR]")
	}
}
