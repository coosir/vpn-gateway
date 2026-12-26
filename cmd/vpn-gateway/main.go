// Command vpn-gateway is the desktop client. It brings up one TUN interface
// (or a local proxy port) and routes traffic by rule: to the enterprise
// gateway's tunnels, and directly otherwise.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"text/tabwriter"

	"github.com/vpn-gateway/vpn-gateway/internal/client"
	"github.com/vpn-gateway/vpn-gateway/internal/client/engine"
	"github.com/vpn-gateway/vpn-gateway/internal/client/ui"
	"github.com/vpn-gateway/vpn-gateway/internal/version"
)

const usage = `vpn-gateway routes traffic to several VPNs at once through an
enterprise gateway.

Usage:
  vpn-gateway [-config path] <command>

Commands:
  run      bring up routing and keep it in step with the gateway
  status   show what the gateway reports for each tunnel
  config   print the generated sing-box configuration and exit
  check    validate the configuration and the bundle, then exit
  auth     answer interactive login prompts as tunnels raise them
  version  print the client version and exit

run connects at once and asks login prompts on the terminal. With ui.enabled
set it serves the desktop application instead, and connects when told to there.

Bringing up a TUN interface needs elevated privileges. Set proxy.enabled to
use a local SOCKS5 and HTTP port instead, which does not.
`

func main() {
	configPath := flag.String("config", "/etc/vpn-gateway/client.yaml", "path to the client configuration")
	logLevel := flag.String("log-level", "info", "debug, info, warn or error")
	flag.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	flag.Parse()

	if isWindowsService() {
		if err := runWindowsService(*configPath, *logLevel); err != nil {
			os.Exit(1)
		}
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(2)
	}
	if flag.Arg(0) == "version" {
		fmt.Println(version.Full())
		return
	}
	if err := run(ctx, *configPath, *logLevel, flag.Arg(0)); err != nil {
		fmt.Fprintln(os.Stderr, "vpn-gateway:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, configPath, logLevel, command string) error {
	var lvl slog.Level
	if err := lvl.UnmarshalText([]byte(logLevel)); err != nil {
		return fmt.Errorf("bad log level %q: %w", logLevel, err)
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lvl}))

	cfg, err := client.LoadConfig(configPath)
	if err != nil {
		return err
	}

	if command == "check" {
		return printCheck(cfg)
	}

	session := client.NewSession(configPath, engine.Build, log)
	defer session.Close()

	// Connect immediately for one-shot commands or headless runs (without UI).
	// When running with UI enabled (desktop application / background service),
	// start in idle state and wait for the user to manually initiate the connection.
	if command != "run" || !cfg.UI.Enabled {
		// Nobody is at a client that runs without an interface to press
		// connect again when its server, or the network, comes up later.
		err := session.Connect(ctx)
		if err != nil && (command != "run" || !session.KeepTrying(err)) {
			return err
		}
	}
	c := session.Client()

	switch command {
	case "config":
		raw, err := c.Config()
		if err != nil {
			return err
		}
		fmt.Println(string(raw))
		return nil

	case "status":
		return printStatus(c)

	case "auth":
		fmt.Println("waiting for tunnels that need a verification code; press ctrl-c to stop")
		err := client.WatchChallenges(ctx, c.API(), &client.TerminalPrompter{In: os.Stdin, Out: os.Stdout})
		if errors.Is(err, context.Canceled) {
			return nil
		}
		return err

	case "run":
		// Challenges go to whichever is listening: the interface when it is
		// running, the terminal otherwise. Either way a tunnel that needs a
		// code after reconnecting does not require a second command.
		prompter := client.Prompter(&client.TerminalPrompter{In: os.Stdin, Out: os.Stdout})
		if cfg.UI.Enabled {
			token, err := ui.LoadOrCreateToken(cfg.UI.StateDir)
			if err != nil {
				return err
			}
			srv := ui.New(session, configPath, token, log)
			addr, err := ui.Serve(ctx, cfg.UI.Listen, srv.Handler(), log)
			if err != nil {
				return err
			}
			linkPath := cfg.UI.LinkFile
			if linkPath == "" {
				linkPath = client.ServiceLinkPath(configPath)
			}
			if err := ui.WriteLink(linkPath, addr, token, cfg.UI.LinkOwner); err != nil {
				log.Warn("could not record the interface link", "path", linkPath, "error", err)
			} else {
				log.Info("recorded the interface link", "path", linkPath)
			}
			// Said on the terminal whatever the log level: a client waiting to
			// be told looks the same as one that is stuck.
			fmt.Printf("waiting for the desktop application on %s; set ui.enabled to false to connect without it\n", addr)
			prompter = srv.Prompter()
		}
		go client.FollowChallenges(ctx, session.CurrentAPI, prompter)

		<-ctx.Done()
		log.Info("shutting down")
		// Closing tears down the TUN interface and the system routes that
		// point at it; leaving them behind would take the machine offline.
		return session.Close()

	default:
		return fmt.Errorf("unknown command %q", command)
	}
}

// printCheck describes a configuration that loaded.
func printCheck(cfg *client.Config) error {
	fmt.Printf("configuration is valid\n")
	fmt.Printf("  ingress    tun=%t proxy=%t\n", cfg.TUN.Enabled, cfg.Proxy.Enabled)

	if cfg.Bundle == "" {
		fmt.Printf("  gateway    not configured\n")
		return nil
	}
	bundle, err := client.LoadBundle(cfg.Bundle)
	if errors.Is(err, os.ErrNotExist) {
		fmt.Printf("  gateway    no bundle imported yet (%s)\n", cfg.Bundle)
		return nil
	}
	if err != nil {
		return err
	}
	fmt.Printf("  server     %s (sni %s)\n", bundle.Server.Address, bundle.Server.ServerName)
	fmt.Printf("  api        %s\n", bundle.Server.APIURL)
	if len(bundle.Tunnels) > 0 {
		fmt.Printf("  tunnels    %d in bundle (dynamic sync enabled)\n", len(bundle.Tunnels))
	} else {
		fmt.Printf("  tunnels    dynamic from server API\n")
	}
	fmt.Printf("  rules      %d explicit, auto_routes=%t auto_domains=%t\n",
		len(cfg.Rules), cfg.AutoRoutes, cfg.AutoDomains)
	fmt.Printf("  on_failure %s\n", cfg.OnFailure)
	return nil
}

func printStatus(c *client.Client) error {
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "TUNNEL\tSTATE\tROUTES\tDNS\tUDP")
	for _, t := range c.Tunnels() {
		state := "down"
		if t.Up {
			state = "up"
		}
		dns := "-"
		if len(t.DNS) > 0 {
			dns = t.DNS[0]
		}
		fmt.Fprintf(w, "%s\t%s\t%d\t%s\t%t\n", t.Name, state, len(t.Routes), dns, t.UDP)
	}
	return w.Flush()
}
