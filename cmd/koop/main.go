package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/koocodes/koop/internal/audit"
	"github.com/koocodes/koop/internal/config"
	"github.com/koocodes/koop/internal/proxy"
)

var version = "0.1.0"

// Command selects the CLI subcommand.
type Command int

const (
	CmdServe Command = iota
	CmdCheck
	CmdVersion
)

// ServerConfig configures the HTTP server listener and timeouts.
type ServerConfig struct {
	Host           string
	Port           uint16
	WorkerCount    uint64
	QueueCapacity  uint64
	ReadTimeoutSec uint32
}

func defaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:           "127.0.0.1",
		Port:           8080,
		WorkerCount:    64,
		QueueCapacity:  1024,
		ReadTimeoutSec: 30,
	}
}

var (
	ErrMissingFlagValue   = errors.New("missing flag value")
	ErrUnknownFlag        = errors.New("unknown flag")
	ErrUnexpectedArgument = errors.New("unexpected argument")
	ErrConflictingFlags   = errors.New("conflicting flags")
	ErrInvalidServerCfg   = errors.New("invalid server configuration")
)

// CLIOptions holds parsed CLI arguments.
type CLIOptions struct {
	Command               Command
	ConfigSource          config.ConfigSource
	HostOverride          *string
	PortOverride          *uint16
	WorkerCountOverride   *uint64
	QueueCapacityOverride *uint64
}

func parseCLI(args []string) (CLIOptions, error) {
	opts := CLIOptions{
		Command:      CmdServe,
		ConfigSource: config.ConfigSource{DefaultHome: true},
	}

	for i := 1; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--version" || arg == "-V":
			if opts.Command == CmdCheck {
				return CLIOptions{}, ErrConflictingFlags
			}
			opts.Command = CmdVersion

		case arg == "--check":
			if opts.Command == CmdVersion {
				return CLIOptions{}, ErrConflictingFlags
			}
			opts.Command = CmdCheck

		case arg == "--config" || arg == "-c":
			if i+1 >= len(args) {
				return CLIOptions{}, ErrMissingFlagValue
			}
			if !opts.ConfigSource.DefaultHome {
				return CLIOptions{}, ErrUnexpectedArgument
			}
			i++
			opts.ConfigSource = config.ConfigSource{Path: args[i]}

		case arg == "--host":
			if i+1 >= len(args) {
				return CLIOptions{}, ErrMissingFlagValue
			}
			i++
			h := args[i]
			opts.HostOverride = &h

		case arg == "--port":
			if i+1 >= len(args) {
				return CLIOptions{}, ErrMissingFlagValue
			}
			i++
			p, err := strconv.ParseUint(args[i], 10, 16)
			if err != nil {
				return CLIOptions{}, err
			}
			port := uint16(p)
			opts.PortOverride = &port

		case arg == "--workers":
			if i+1 >= len(args) {
				return CLIOptions{}, ErrMissingFlagValue
			}
			i++
			w, err := strconv.ParseUint(args[i], 10, 64)
			if err != nil {
				return CLIOptions{}, err
			}
			opts.WorkerCountOverride = &w

		case arg == "--queue-cap":
			if i+1 >= len(args) {
				return CLIOptions{}, ErrMissingFlagValue
			}
			i++
			q, err := strconv.ParseUint(args[i], 10, 64)
			if err != nil {
				return CLIOptions{}, err
			}
			opts.QueueCapacityOverride = &q

		case strings.HasPrefix(arg, "-"):
			return CLIOptions{}, fmt.Errorf("%w: %s", ErrUnknownFlag, arg)

		default:
			if !opts.ConfigSource.DefaultHome {
				return CLIOptions{}, ErrUnexpectedArgument
			}
			opts.ConfigSource = config.ConfigSource{Path: arg}
		}
	}

	return opts, nil
}

func initProxyAndServerConfig(cli CLIOptions) (*proxy.Proxy, ServerConfig, error) {
	p, err := proxy.NewFromSource(cli.ConfigSource)
	if err != nil {
		return nil, ServerConfig{}, err
	}

	cfg := defaultServerConfig()
	dcfg := p.Config()
	cfg.Host = dcfg.ListenHost
	cfg.Port = dcfg.ListenPort

	if cli.HostOverride != nil {
		cfg.Host = *cli.HostOverride
	}
	if cli.PortOverride != nil {
		cfg.Port = *cli.PortOverride
	}
	if cli.HostOverride != nil || cli.PortOverride != nil {
		p.OverrideListenAddress(cfg.Host, cfg.Port)
	}
	if cli.WorkerCountOverride != nil {
		cfg.WorkerCount = *cli.WorkerCountOverride
	}
	if cli.QueueCapacityOverride != nil {
		cfg.QueueCapacity = *cli.QueueCapacityOverride
	}

	if cfg.WorkerCount == 0 || cfg.QueueCapacity == 0 {
		p.Close()
		return nil, ServerConfig{}, ErrInvalidServerCfg
	}
	return p, cfg, nil
}

func newHTTPServer(p http.Handler, cfg ServerConfig) *http.Server {
	readTimeout := time.Duration(cfg.ReadTimeoutSec) * time.Second
	return &http.Server{
		Addr:              net.JoinHostPort(cfg.Host, strconv.Itoa(int(cfg.Port))),
		Handler:           p,
		ReadHeaderTimeout: readTimeout,
		IdleTimeout:       readTimeout,
		WriteTimeout:      0, // Never time out parked HITL approval handlers
	}
}

func serve(ctx context.Context, p *proxy.Proxy, cfg ServerConfig) error {
	srv := newHTTPServer(p, cfg)
	ln, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		return err
	}

	log.Printf("http server listening on http://%s (services=%d)", ln.Addr().String(), len(p.Config().Services))

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Serve(ln)
	}()

	select {
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		log.Println("shutdown signal received; draining active workers")
		p.ApprovalStore.CancelAll()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
		p.AuditLogger.Flush()
		err := <-errCh
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

func run(args []string, stdout io.Writer) error {
	cli, err := parseCLI(args)
	if err != nil {
		return err
	}

	switch cli.Command {
	case CmdVersion:
		_, err := fmt.Fprintf(stdout, "koop %s\n", version)
		return err

	case CmdCheck:
		p, err := proxy.NewFromSourceWithOptions(cli.ConfigSource, proxy.InitOptions{
			AuditMode: audit.ModeDisabled,
		})
		if err != nil {
			return err
		}
		defer p.Close()
		_, err = fmt.Fprintf(stdout, "koop config ok (%d services)\n", len(p.Config().Services))
		return err

	case CmdServe:
		p, cfg, err := initProxyAndServerConfig(cli)
		if err != nil {
			return err
		}
		defer p.Close()

		sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()

		return serve(sigCtx, p, cfg)

	default:
		return nil
	}
}

func main() {
	if err := run(os.Args, os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "koop: %v\n", err)
		os.Exit(1)
	}
}
