package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/unisequence/h2u/internal/client"
	"github.com/unisequence/h2u/internal/server"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	mode := os.Args[1]
	switch mode {
	case "server":
		fs := flag.NewFlagSet("server", flag.ExitOnError)
		cfgPath := fs.String("c", "", "path to server JSON config file")
		_ = fs.Parse(os.Args[2:])
		if *cfgPath == "" {
			usage()
			os.Exit(2)
		}
		data, err := os.ReadFile(*cfgPath)
		if err != nil {
			log.Fatalf("read config: %v", err)
		}
		var cfg server.Config
		if err := json.Unmarshal(data, &cfg); err != nil {
			log.Fatalf("parse server config: %v", err)
		}
		srv := server.New(cfg)
		go waitServerSignals(*cfgPath, srv)
		if err := srv.Run(); err != nil {
			log.Printf("server stopped: %v", err)
		}

	case "client":
		fs := flag.NewFlagSet("client", flag.ExitOnError)
		cfgPath := fs.String("c", "", "path to client JSON config file")
		uri := fs.String("u", "", "h2u:// connection URI (alternative to -c)")
		listen := fs.String("l", "127.0.0.1:10808", "local SOCKS5 listen address (used with -u)")
		_ = fs.Parse(os.Args[2:])

		var cfg client.Config
		var err error
		switch {
		case *uri != "":
			cfg, err = client.ParseURI(*uri, *listen)
			if err != nil {
				log.Fatalf("parse URI: %v", err)
			}
		case *cfgPath != "":
			data, rerr := os.ReadFile(*cfgPath)
			if rerr != nil {
				log.Fatalf("read config: %v", rerr)
			}
			if uerr := json.Unmarshal(data, &cfg); uerr != nil {
				log.Fatalf("parse client config: %v", uerr)
			}
		default:
			usage()
			os.Exit(2)
		}
		cli, err := client.New(cfg)
		if err != nil {
			log.Fatalf("init client: %v", err)
		}
		go waitSignal(func() { _ = cli.Close() })
		if err := cli.Start(); err != nil {
			log.Printf("client stopped: %v", err)
		}

	case "share":
		fs := flag.NewFlagSet("share", flag.ExitOnError)
		cfgPath := fs.String("c", "", "path to server JSON config file")
		host := fs.String("host", "", "public HTTPS domain/host (e.g. example.com)")
		port := fs.Int("port", 443, "public HTTPS port")
		udpIP := fs.String("udp-ip", "", "public UDP IP (optional, overrides DNS)")
		userName := fs.String("user", "default", "user name from server.json users map (or 'default' for psk)")
		fp := fs.String("fp", "auto", "uTLS fingerprint profile (auto/firefox/safari/ios/native)")
		_ = fs.Parse(os.Args[2:])
		if *cfgPath == "" || *host == "" {
			fmt.Fprintf(os.Stderr, "Usage: h2u share -c server.json -host example.com [-user name] [-udp-ip 1.2.3.4] [-port 443]\n")
			os.Exit(2)
		}
		data, err := os.ReadFile(*cfgPath)
		if err != nil {
			log.Fatalf("read config: %v", err)
		}
		var cfg server.Config
		if err := json.Unmarshal(data, &cfg); err != nil {
			log.Fatalf("parse server config: %v", err)
		}
		token := ""
		if u, ok := cfg.Users[*userName]; ok && u.Token != "" {
			token = u.Token
		} else if *userName == "default" && cfg.PSK != "" {
			token = cfg.PSK
		}
		if token == "" {
			log.Fatalf("user %q not found or has empty token in %s", *userName, *cfgPath)
		}
		fmt.Println(client.FormatURI(*host, *port, token, *udpIP, "", *fp, cfg.KCPWindow, *userName))

	case "gen-token":
		b := make([]byte, 24)
		_, _ = rand.Read(b)
		fmt.Println(hex.EncodeToString(b))

	default:
		usage()
		os.Exit(2)
	}
}

func waitSignal(fn func()) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM)
	<-ch
	fn()
}

func usage() {
	fmt.Fprintf(os.Stderr, `Usage:
  h2u server -c server.json
  h2u client -c client.json
  h2u client -u "h2u://<token>@<host>[:443]?udp_ip=..." [-l 127.0.0.1:10808]
  h2u share  -c server.json -host example.com [-user name] [-udp-ip 1.2.3.4]
  h2u gen-token
`)
}
