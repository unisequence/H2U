package main

import (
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
	fs := flag.NewFlagSet(mode, flag.ExitOnError)
	cfgPath := fs.String("c", "", "path to JSON config file")
	_ = fs.Parse(os.Args[2:])

	if *cfgPath == "" {
		usage()
		os.Exit(2)
	}

	data, err := os.ReadFile(*cfgPath)
	if err != nil {
		log.Fatalf("read config: %v", err)
	}

	switch mode {
	case "server":
		var cfg server.Config
		if err := json.Unmarshal(data, &cfg); err != nil {
			log.Fatalf("parse server config: %v", err)
		}
		srv := server.New(cfg)
		go waitSignal(func() { _ = srv.Close() })
		if err := srv.Run(); err != nil {
			log.Printf("server stopped: %v", err)
		}

	case "client":
		var cfg client.Config
		if err := json.Unmarshal(data, &cfg); err != nil {
			log.Fatalf("parse client config: %v", err)
		}
		cli, err := client.New(cfg)
		if err != nil {
			log.Fatalf("init client: %v", err)
		}
		go waitSignal(func() { _ = cli.Close() })
		if err := cli.Start(); err != nil {
			log.Printf("client stopped: %v", err)
		}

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
	fmt.Fprintf(os.Stderr, "Usage:\n  h2u server -c server.json\n  h2u client -c client.json\n")
}
