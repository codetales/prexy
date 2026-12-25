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
	"path/filepath"
	"syscall"
	"time"

	"github.com/codetales/prexy/internal/config"
	"github.com/codetales/prexy/internal/proxy"
	"github.com/codetales/prexy/internal/service"
)

const usage = `Usage:
  prexy run [--config PATH] [-v]   run in the foreground (the default)
  prexy setup [--config PATH]      install and start the macOS LaunchAgent
  prexy start                      start the LaunchAgent
  prexy stop                       stop it until 'prexy start' or the next login
  prexy status                     show whether it is running
  prexy version                    print the version
  prexy help                       print this text

The configuration defaults to %s.
`

func main() {
	args := os.Args[1:]
	cmd := "run"
	if len(args) > 0 && len(args[0]) > 0 && args[0][0] != '-' {
		cmd, args = args[0], args[1:]
	}
	var err error
	switch cmd {
	case "run":
		err = run(args)
	case "setup":
		err = setup(args)
	case "start":
		err = noArgs(cmd, args, service.Start)
		if err == nil {
			fmt.Println("prexy started")
		}
	case "stop":
		err = noArgs(cmd, args, service.Stop)
		if err == nil {
			fmt.Println("prexy stopped until 'prexy start' or the next login")
		}
	case "status":
		err = noArgs(cmd, args, func() error {
			s, err := service.Status()
			if err == nil {
				_, log, _ := service.Paths()
				fmt.Printf("prexy: %s\nlog: %s\n", s, log)
			}
			return err
		})
	case "version":
		err = noArgs(cmd, args, func() error {
			fmt.Println(versionLine())
			return nil
		})
	case "help":
		fmt.Printf(usage, config.DefaultPath())
	default:
		fmt.Fprintf(os.Stderr, "prexy: unknown command %q\n\n"+usage, cmd, config.DefaultPath())
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "prexy: %v\n", err)
		os.Exit(1)
	}
}

func noArgs(name string, args []string, fn func() error) error {
	if len(args) > 0 {
		return fmt.Errorf("%s takes no arguments", name)
	}
	return fn()
}

func run(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	cfgPath := fs.String("config", config.DefaultPath(), "path to the TOML configuration")
	verbose := fs.Bool("v", false, "log debug messages")
	showVersion := fs.Bool("version", false, "print the version and exit")
	fs.Parse(args)
	if *showVersion {
		fmt.Println(versionLine())
		return nil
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
	// Run returns an error when a listener failed. main then exits with an
	// error, which is what makes launchd start prexy again.
	return proxy.New(cfg, log, version).Run(ctx)
}

func setup(args []string) error {
	fs := flag.NewFlagSet("setup", flag.ExitOnError)
	cfgPath := fs.String("config", config.DefaultPath(), "path to the TOML configuration")
	fs.Parse(args)
	if fs.NArg() > 0 {
		return fmt.Errorf("setup takes no arguments besides --config")
	}
	abs, err := filepath.Abs(*cfgPath)
	if err != nil {
		return err
	}
	cfg, err := config.Load(abs)
	if err != nil {
		return fmt.Errorf("%s: %v", abs, err)
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return err
	}
	// Under Homebrew the resolved path names one version's directory, which
	// `brew upgrade` deletes; record the path that survives upgrades.
	exe = service.StableProgram(exe)
	_, logPath, err := service.Paths()
	if err != nil {
		return err
	}
	plist, err := service.Install(service.Agent{Program: exe, Config: abs, Path: os.Getenv("PATH"), Log: logPath})
	if err != nil {
		return err
	}
	fmt.Printf("Installed %s\n  program: %s\n  config:  %s\n  log:     %s\n", plist, exe, abs, logPath)
	time.Sleep(time.Second)
	if s, err := service.Status(); err == nil {
		fmt.Printf("prexy: %s\n", s)
	}
	fmt.Println("\nPoint each Rex.app host at its listener:")
	for _, u := range cfg.Upstreams {
		network, addr, _ := config.ParseListen(u.Listen)
		if network == "tcp" {
			addr = "http://" + addr
		}
		fmt.Printf("  %-12s %s\n", u.Name, addr)
	}
	fmt.Println("\nRun `prexy setup` again after moving the binary or the config, or changing PATH.")
	return nil
}
