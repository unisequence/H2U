//go:build windows

package main

import (
	"os"
	"os/signal"
	"syscall"

	"github.com/unisequence/h2u/internal/server"
)

func waitServerSignals(_ string, srv *server.Server) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM)
	<-ch
	_ = srv.Close()
}
