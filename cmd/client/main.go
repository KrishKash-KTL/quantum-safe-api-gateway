package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"runtime"
	"time"

	"pqc-api-gateway/internal/crypto"
	"pqc-api-gateway/internal/gateway"
	"pqc-api-gateway/internal/telemetry"
)

func main() {
	gatewayURL := flag.String("url", envOrDefault("GATEWAY_URL", "http://localhost:8080"), "Base URL of the PQC API Gateway")
	iterations := flag.Int("n", 10, "Number of handshake iterations per mode")
	outDir := flag.String("out", "benchmarks", "Directory for JSON and CSV reports")
	flag.Parse()

	httpClient := &http.Client{Timeout: 10 * time.Second}

	trustedKeys, err := fetchPublicKeys(httpClient, *gatewayURL)
	if err != nil {
		log.Fatalf("[CLIENT] Failed to fetch gateway public keys: %v", err)
	}

	collector := telemetry.NewCollector()
	modes := []crypto.Mode{crypto.ModeClassical, crypto.ModeHybrid, crypto.ModeFullPQC}

	for _, mode := range modes {
		log.Printf("[CLIENT] Benchmarking mode=%s (%d runs)...", mode, *iterations)
		for i := 0; i < *iterations; i++ {
			sample, err := runSingleFlow(httpClient, *gatewayURL, mode, trustedKeys)
			if err != nil {
				log.Fatalf("[CLIENT] Flow failed on mode=%s run=%d: %v", mode, i+1, err)
			}
			collector.Record(sample)
		}
	}

	fmt.Print(collector.FormatReport())

	jsonPath := *outDir + "/report.json"
	csvPath := *outDir + "/report.csv"
	if err := collector.ExportJSON(jsonPath); err != nil {
		log.Fatalf("[CLIENT] Failed to export JSON report: %v", err)
	}
	if err := collector.ExportCSV(csvPath); err != nil {
		log.Fatalf("[CLIENT] Failed to export CSV report: %v", err)
	}

	log.Printf("[CLIENT] Saved reports to %s and %s", jsonPath, csvPath)
}

func fetchPublicKeys(client *http.Client, baseURL string) (crypto.IdentityPublicKeys, error) {
	resp, err := client.Get(baseURL + "/keys")
	if err != nil {
		return crypto.IdentityPublicKeys{}, err
	}
	defer resp.Body.Close()

	var pub crypto.IdentityPublicKeys
	if err := json.NewDecoder(resp.Body).Decode(&pub); err != nil {
		return crypto.IdentityPublicKeys{}, err
	}
	return pub, nil
}

func runSingleFlow(client *http.Client, baseURL string, mode crypto.Mode, trustedPub crypto.IdentityPublicKeys) (telemetry.Sample, error) {
	start := time.Now()

	// Step 1: Request ServerHello
	initReq, _ := http.NewRequest(http.MethodPost, baseURL+"/handshake/init", nil)
	initReq.Header.Set(gateway.HeaderCryptoMode, string(mode))

	initResp, err := client.Do(initReq)
	if err != nil {
		return telemetry.Sample{}, fmt.Errorf("handshake init: %w", err)
	}
	defer initResp.Body.Close()

	if initResp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(initResp.Body)
		return telemetry.Sample{}, fmt.Errorf("handshake init status %d: %s", initResp.StatusCode, string(body))
	}

	var hello crypto.ServerHello
	if err := json.NewDecoder(initResp.Body).Decode(&hello); err != nil {
		return telemetry.Sample{}, fmt.Errorf("decode ServerHello: %w", err)
	}

	// Step 2: Verify signature & derive session key
	finish, sessionKey, err := crypto.ClientRespond(&hello, trustedPub)
	if err != nil {
		return telemetry.Sample{}, fmt.Errorf("client respond: %w", err)
	}

	// Step 3: Send ClientFinish
	finishBody, _ := json.Marshal(finish)
	finishResp, err := client.Post(baseURL+"/handshake/finish", "application/json", bytes.NewReader(finishBody))
	if err != nil {
		return telemetry.Sample{}, fmt.Errorf("handshake finish: %w", err)
	}
	defer finishResp.Body.Close()

	if finishResp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(finishResp.Body)
		return telemetry.Sample{}, fmt.Errorf("handshake finish status %d: %s", finishResp.StatusCode, string(body))
	}

	latencyMs := float64(time.Since(start).Microseconds()) / 1000.0
	sizes := crypto.MeasureSizes(&hello, finish)

	// Step 4: Verify encrypted API round-trip through reverse proxy
	proxyReq, _ := http.NewRequest(http.MethodGet, baseURL+"/proxy/api/v1/orders", nil)
	proxyReq.Header.Set(gateway.HeaderSessionID, hello.SessionID)

	proxyResp, err := client.Do(proxyReq)
	if err != nil {
		return telemetry.Sample{}, fmt.Errorf("proxy request: %w", err)
	}
	defer proxyResp.Body.Close()

	var env gateway.EncryptedEnvelope
	if err := json.NewDecoder(proxyResp.Body).Decode(&env); err != nil {
		return telemetry.Sample{}, fmt.Errorf("decode proxy envelope: %w", err)
	}
	ct, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return telemetry.Sample{}, fmt.Errorf("decode response base64: %w", err)
	}
	if _, err := crypto.Decrypt(sessionKey, ct, []byte(string(mode))); err != nil {
		return telemetry.Sample{}, fmt.Errorf("decrypt backend response: %w", err)
	}

	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)

	return telemetry.Sample{
		Mode:               mode,
		Timestamp:          time.Now().UTC(),
		HandshakeLatencyMs: latencyMs,
		ServerPKBytes:      sizes.ServerPublicKeyBytes,
		SignatureBytes:     sizes.SignatureBytes,
		ClientReplyBytes:   sizes.ClientReplyBytes,
		TotalBytes:         sizes.TotalBytes,
		HeapAllocKB:        mem.HeapAlloc / 1024,
	}, nil
}

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}