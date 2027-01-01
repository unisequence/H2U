//go:build !windows

package main

import (
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/unisequence/h2u/internal/server"
)

func waitServerSignals(cfgPath string, srv *server.Server) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	for sig := range ch {
		if sig == syscall.SIGHUP {
			if err := srv.ReloadUsers(cfgPath); err != nil {
				log.Printf("[server] reload failed: %v", err)
			}
			continue
		}
		_ = srv.Close()
		return
	}
}
