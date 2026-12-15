// Command prexy is an authorization proxy between the native Rex client and
// untrusted Rex servers. See README.md.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"prexy/internal/config"
	"prexy/internal/proxy"
)

var version = "dev"

func main() {
	cfgPath := flag.String("config", config.DefaultPath(), "path to the TOML configuration")
	verbose := flag.Bool("v", false, "log debug messages")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println("prexy", version)
		return
	}
	level := slog.LevelInfo
	if *verbose {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "prexy: %s: %v\n", *cfgPath, err)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := proxy.New(cfg, log, version).Run(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "prexy: %v\n", err)
		os.Exit(1)
	}
}
