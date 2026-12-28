package main

import (
	"encoding/json"
	"log"
	"net/http"
	"os"
	"time"
)

func main() {
	port := os.Getenv("BACKEND_PORT")
	if port == "" {
		port = "9090"
	}

	mux := http.NewServeMux()

	mux.HandleFunc("/api/v1/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"service":      "orders-backend",
			"status":       "healthy",
			"pqc_mode":     r.Header.Get("X-PQC-Mode"),
			"pqc_verified": r.Header.Get("X-PQC-Verified"),
			"timestamp":    time.Now().UTC().Format(time.RFC3339),
		})
	})

	mux.HandleFunc("/api/v1/orders", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			writeJSON(w, http.StatusOK, map[string]any{
				"orders": []map[string]any{
					{"id": "ORD-101", "item": "Quantum HSM License", "amount": 499},
					{"id": "ORD-102", "item": "Zero-Trust API Shield", "amount": 299},
				},
				"received_via_mode": r.Header.Get("X-PQC-Mode"),
			})
		case http.MethodPost:
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
				return
			}
			writeJSON(w, http.StatusCreated, map[string]any{
				"message":           "order created securely",
				"order":             body,
				"received_via_mode": r.Header.Get("X-PQC-Mode"),
			})
		default:
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		}
	})

	addr := ":" + port
	log.Printf("[BACKEND] Listening on http://localhost%s", addr)
	log.Fatal(http.ListenAndServe(addr, mux))
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}