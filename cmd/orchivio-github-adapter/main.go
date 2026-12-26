// Command orchivio-github-adapter serves the CodeHostAdapter gRPC service backed by a GitHub App.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	pluginv1 "github.com/orchivio/orchestrator/contract/gen/orchivio/plugin/v1"
	"github.com/orchivio/orchestrator/contract/secretref"
	"google.golang.org/grpc"

	"github.com/orchivio/adapter-github/internal/github"
	"github.com/orchivio/adapter-github/internal/server"
)

const (
	defaultAPI    = "https://api.github.com"
	defaultWeb    = "https://github.com"
	defaultCloneB = "https://github.com"
	defaultAddr   = "127.0.0.1:7201" // insecure gRPC, bind localhost; mTLS before remote workers
	stopTimeout   = 10 * time.Second
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	slog.SetDefault(log) // internal/github logs failed polls via slog
	if err := run(log); err != nil {
		log.Error("fatal", "error", err.Error())
		os.Exit(1)
	}
}

func env(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

func run(log *slog.Logger) error {
	appID, err := strconv.ParseInt(os.Getenv("GITHUB_APP_ID"), 10, 64)
	if err != nil {
		return fmt.Errorf("GITHUB_APP_ID must be an integer")
	}
	pemText, err := secretref.Env{Lookup: os.LookupEnv}.Resolve(os.Getenv("GITHUB_APP_PRIVATE_KEY_REF"))
	if err != nil {
		return fmt.Errorf("resolve GITHUB_APP_PRIVATE_KEY_REF: %w", err)
	}
	key, err := github.ParsePrivateKey(pemText)
	if err != nil {
		return err
	}
	clientID := os.Getenv("GITHUB_CLIENT_ID")
	if clientID == "" {
		return fmt.Errorf("GITHUB_CLIENT_ID is required")
	}
	clientSecret, err := secretref.Env{Lookup: os.LookupEnv}.Resolve(os.Getenv("GITHUB_CLIENT_SECRET_REF"))
	if err != nil {
		return fmt.Errorf("resolve GITHUB_CLIENT_SECRET_REF: %w", err)
	}
	app := github.NewApp(github.Config{
		APIURL: env("GITHUB_API_URL", defaultAPI), WebURL: env("GITHUB_OAUTH_URL", defaultWeb),
		AppID: appID, Key: key, ClientID: clientID, ClientSecret: clientSecret, Now: time.Now,
	})
	interval, err := time.ParseDuration(env("GITHUB_POLL_INTERVAL", server.DefaultPollInterval.String()))
	if err != nil || interval <= 0 {
		return fmt.Errorf("GITHUB_POLL_INTERVAL must be a positive duration")
	}
	lis, err := net.Listen("tcp", env("ORCHIVIO_GRPC_ADDR", defaultAddr))
	if err != nil {
		return err
	}
	// ponytail: insecure gRPC (dev, localhost); add TLS/mTLS before exposing beyond the host.
	g := grpc.NewServer()
	srv := server.New(app, defaultCloneB)
	srv.PollInterval = interval
	if ref := os.Getenv("GITHUB_WEBHOOK_SECRET_REF"); ref != "" {
		if srv.WebhookSecret, err = (secretref.Env{Lookup: os.LookupEnv}).Resolve(ref); err != nil {
			return fmt.Errorf("resolve GITHUB_WEBHOOK_SECRET_REF: %w", err)
		}
	}
	pluginv1.RegisterCodeHostAdapterServer(g, srv)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	errs := make(chan error, 1)
	go func() { errs <- g.Serve(lis) }()
	log.Info("github adapter listening", "addr", lis.Addr().String(), "webhooks", srv.WebhookSecret != "")
	select {
	case err := <-errs:
		return err
	case <-ctx.Done():
	}
	done := make(chan struct{})
	go func() { g.GracefulStop(); close(done) }()
	select {
	case <-done:
	case <-time.After(stopTimeout):
		g.Stop()
	}
	return nil
}
