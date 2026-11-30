package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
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
		fmt.Println(s.PublicKey())
		return nil
	default:
		return errors.New("usage: ento cosign run --network NAME --listen ADDR:PORT [--peers KEY,...] [--enforce] [--state-dir DIR] | key --network NAME [--state-dir DIR]")
	}
}
