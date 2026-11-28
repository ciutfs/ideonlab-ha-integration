package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/ideonlab/connect/agent/edge"
	"github.com/ideonlab/connect/agent/ha"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	if err := run(os.Args[1], os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		os.Exit(1)
	}
}

func run(cmd string, args []string) error {
	switch cmd {
	case "version", "-version", "--version":
		fmt.Println(edge.Version)
		return nil
	case "enroll":
		return cmdEnroll(args)
	case "run":
		return cmdRun(args)
	case "status":
		return cmdStatus(args)
	case "reset":
		return cmdReset(args)
	case "rotate":
		return cmdRotate(args)
	case "health":
		return cmdHealth(args)
	case "help", "-h", "--help":
		usage()
		return nil
	default:
		usage()
		return errors.New("unknown command")
	}
}

func cmdEnroll(args []string) error {
	for _, arg := range args {
		if arg == "--token" || strings.HasPrefix(arg, "--token=") {
			return errors.New("pass the code on stdin, not as an argument")
		}
	}
	cfg := fromEnv()
	lock, err := edge.LockState(cfg.StateDir)
	if err != nil {
		return err
	}
	defer lock.Close()
	token, err := readCode()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	err = edge.Enroll(ctx, cfg.StateDir, cfg.APIURL, token, cfg.GatewayName, nil)
	if errors.Is(err, edge.ErrAlreadyEnrolled) {
		fmt.Fprintln(os.Stderr, "controller is already enrolled")
		return nil
	}
	return err
}

func cmdRun(args []string) error {
	if len(args) > 0 {
		return errors.New("run does not take arguments")
	}
	cfg := fromEnv()
	if cfg.Profile == "invalid" {
		return errors.New("IDEONLAB_PROFILE must be generic or homeassistant")
	}
	if os.Getenv("IDEONLAB_ENV") == "production" && cfg.DevTLS {
		return errors.New("IDEONLAB_DEV_TLS is not available in production")
	}
	agent, err := edge.New(cfg)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	// EOF also stops the agent if its owning Home Assistant process crashes.
	if os.Getenv("IDEONLAB_PARENT_PIPE") == "1" {
		go func() {
			_, _ = io.Copy(io.Discard, os.Stdin)
			stop()
			// External operations must not leave an orphan after parent death.
			time.Sleep(12 * time.Second)
			os.Exit(0)
		}()
	}
	return agent.Run(ctx)
}

func cmdStatus(args []string) error {
	if len(args) > 0 {
		return errors.New("status does not take arguments")
	}
	cfg := fromEnv()
	snap, err := edge.ReadStatus(cfg.StateDir)
	if err != nil {
		st, ok, loadErr := edge.Load(cfg.StateDir)
		if loadErr != nil {
			return loadErr
		}
		snap = edge.Snapshot{Version: edge.Version, Tunnel: "unknown", Upstream: "unknown"}
		if ok {
			snap.Enrolled = edge.Enrolled(cfg.StateDir)
			snap.Hostname = st.Hostname
			if st.Hostname != "" {
				snap.URL = "https://" + st.Hostname
			}
		}
	}
	fmt.Printf("version: %s\nenrolled: %t\ntunnel: %s\nupstream: %s\nurl: %s\ncertificate: %s\nerror: %s\n",
		snap.Version, snap.Enrolled, snap.Tunnel, snap.Upstream, snap.URL, snap.CertificateState, snap.LastErrorCode)
	return nil
}

func cmdReset(args []string) error {
	yes := false
	for _, arg := range args {
		if arg == "--yes" {
			yes = true
		} else {
			return errors.New("reset only accepts --yes")
		}
	}
	if !yes {
		return errors.New("reset requires --yes")
	}
	return edge.Reset(fromEnv().StateDir)
}

func cmdRotate(args []string) error {
	if len(args) > 0 {
		return errors.New("rotate does not take arguments")
	}
	cfg := fromEnv()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := edge.RotateCredential(ctx, cfg.StateDir, cfg.APIURL); err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "agent credential replaced")
	return nil
}

func cmdHealth(args []string) error {
	if len(args) > 0 {
		return errors.New("health does not take arguments")
	}
	cfg := fromEnv()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+cfg.ManagementAddr+"/healthz", nil)
	if err != nil {
		return err
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, res.Body)
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("health: http %d", res.StatusCode)
	}
	return nil
}

func fromEnv() edge.Config {
	dir := os.Getenv("IDEONLAB_STATE_DIR")
	if dir == "" {
		dir = "/var/lib/ideonlab-agent"
	}
	api := os.Getenv("IDEONLAB_API_URL")
	if api == "" {
		api = "https://ha.ideonlab.ru"
	}
	name := os.Getenv("IDEONLAB_GATEWAY_NAME")
	if name == "" {
		name = "tunnel.ha.ideonlab.ru"
	}
	addr := os.Getenv("IDEONLAB_MANAGEMENT_ADDR")
	if addr == "" {
		addr = "127.0.0.1:8099"
	}
	profile := os.Getenv("IDEONLAB_PROFILE")
	if profile == "" {
		profile = "generic"
	}
	cfg := edge.Config{
		StateDir:        dir,
		APIURL:          api,
		Upstream:        os.Getenv("IDEONLAB_UPSTREAM"),
		ManagementAddr:  addr,
		IngressAllow:    os.Getenv("IDEONLAB_INGRESS_ALLOW"),
		ManagementToken: os.Getenv("IDEONLAB_MANAGEMENT_TOKEN"),
		GatewayName:     name,
		ACMEDirectory:   os.Getenv("IDEONLAB_ACME_DIRECTORY"),
		ACMEEmail:       os.Getenv("IDEONLAB_ACME_EMAIL"),
		DevTLS:          os.Getenv("IDEONLAB_DEV_TLS") == "1",
		RequireVisitorIP: os.Getenv("IDEONLAB_ENV") == "production",
		IntegrationVersion: os.Getenv("IDEONLAB_INTEGRATION_VERSION"),
		Profile:         profile,
	}
	switch profile {
	case "homeassistant":
		cfg.Panel = ha.Panel()
	case "generic":
	default:
		cfg.Profile = "invalid"
	}
	return cfg
}

func readCode() (string, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		b, err := io.ReadAll(io.LimitReader(os.Stdin, 4096))
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(b)), nil
	}
	fmt.Fprint(os.Stderr, "Код подключения: ")
	b, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

func usage() {
	fmt.Fprintln(os.Stderr, `ideonlab-agent enroll
ideonlab-agent run
ideonlab-agent status
ideonlab-agent version
ideonlab-agent reset --yes
ideonlab-agent rotate
ideonlab-agent health

The enrollment code is read from stdin and is not accepted as an argument.`)
}
