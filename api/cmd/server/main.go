package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"mail-control-api/internal/auth"
	"mail-control-api/internal/config"
	"mail-control-api/internal/dms"
	"mail-control-api/internal/handlers"
	"mail-control-api/internal/store"
)

func main() {
	cfg := config.Load()

	level := slog.LevelInfo
	switch cfg.LogLevel {
	case "debug":
		level = slog.LevelDebug
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	}
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: level}))

	if cfg.AdminAPIKey == "" {
		logger.Warn("API_ADMIN_KEY is empty; only database API keys or JWT tokens will be accepted")
	}

	st, err := store.Open(cfg.DBPath)
	if err != nil {
		logger.Error("failed to open sqlite store", "path", cfg.DBPath, "error", err)
		os.Exit(1)
	}
	defer st.Close()

	// Seed initial panel admin user if API_ADMIN_PASSWORD is set and no admin exists yet
	if cfg.AdminPassword != "" {
		if count, err := st.CountAdminUsers(context.Background()); err == nil && count == 0 {
			hash, err := auth.HashPassword(cfg.AdminPassword)
			if err != nil {
				logger.Error("failed to hash API_ADMIN_PASSWORD", "error", err)
				os.Exit(1)
			}
			if _, err := st.CreateAdminUser(context.Background(), cfg.AdminUsername, hash, auth.RoleSuperAdmin, nil); err != nil {
				logger.Error("failed to seed admin user", "error", err)
				os.Exit(1)
			}
			logger.Info("seeded initial panel admin user", "username", cfg.AdminUsername)
		}
	}

	execClient, err := dms.NewExecClient(cfg.DockerHost, cfg.DMSContainerName, cfg.ExecTimeout)
	if err != nil {
		logger.Error("failed to initialize DMS exec client", "docker_host", cfg.DockerHost, "error", err)
		os.Exit(1)
	}

	files := dms.NewConfigFiles(cfg.DMSConfigDir)
	srv := handlers.NewServer(cfg, logger, st, files, execClient)

	httpServer := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srv.Router,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		logger.Info("mail-control-api listening",
			"addr", cfg.ListenAddr,
			"dms_container", cfg.DMSContainerName,
			"dms_fqdn", cfg.DMSFQDN,
		)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("http server failed", "error", err)
			os.Exit(1)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop

	logger.Info("shutting down mail-control-api")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := httpServer.Shutdown(ctx); err != nil {
		logger.Error("graceful shutdown error", "error", err)
	}
}
