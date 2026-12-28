package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"pqc-api-gateway/internal/crypto"
	"pqc-api-gateway/internal/gateway"
)

func main() {
	port := envOrDefault("GATEWAY_PORT", "8080")
	backendURL := envOrDefault("BACKEND_URL", "http://localhost:9090")
	defaultModeRaw := envOrDefault("DEFAULT_CRYPTO_MODE", string(crypto.ModeHybrid))

	defaultMode, err := crypto.ParseMode(defaultModeRaw)
	if err != nil {
		log.Fatalf("[GATEWAY] Invalid DEFAULT_CRYPTO_MODE: %v", err)
	}

	gw, err := gateway.NewGateway(backendURL, defaultMode)
	if err != nil {
		log.Fatalf("[GATEWAY] Initialization failed: %v", err)
	}

	server := &http.Server{
		Addr:         ":" + port,
		Handler:      gw.Handler(),
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 15 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	go func() {
		log.Printf("[GATEWAY] Listening on http://localhost:%s | backend=%s | default_mode=%s",
			port, backendURL, defaultMode)
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("[GATEWAY] Server error: %v", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop

	log.Println("[GATEWAY] Shutting down gracefully...")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = server.Shutdown(ctx)
}

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}