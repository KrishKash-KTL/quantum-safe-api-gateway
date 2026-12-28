package gateway

import (
	"log"
	"net/http"
	"time"

	"pqc-api-gateway/internal/crypto"
)

const (
	HeaderCryptoMode = "X-Crypto-Mode"
	HeaderSessionID  = "X-Session-ID"
)

// ResolveMode reads the requested mode from the X-Crypto-Mode header,
// falling back to the gateway's configured default mode.
func ResolveMode(r *http.Request, defaultMode crypto.Mode) (crypto.Mode, error) {
	raw := r.Header.Get(HeaderCryptoMode)
	if raw == "" {
		return defaultMode, nil
	}
	return crypto.ParseMode(raw)
}

// SecurityHeaders adds baseline HTTP hardening headers to every response.
func SecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (sr *statusRecorder) WriteHeader(code int) {
	sr.status = code
	sr.ResponseWriter.WriteHeader(code)
}

// RequestLogger logs method, path, negotiated crypto header, status, and duration.
func RequestLogger(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)

		mode := r.Header.Get(HeaderCryptoMode)
		if mode == "" {
			mode = "-"
		}
		log.Printf("[GATEWAY] %s %s | mode=%s | status=%d | latency=%s",
			r.Method, r.URL.Path, mode, rec.status, time.Since(start).Round(time.Microsecond))
	})
}// ... upar RequestLogger function khatam hone wali '}' line ke baad ek blank line chhod kar:

// ModeRank maps each cryptographic mode to an ordinal security level.
func ModeRank(mode crypto.Mode) int {
	switch mode {
	case crypto.ModeClassical:
		return 1
	case crypto.ModeHybrid:
		return 2
	case crypto.ModeFullPQC:
		return 3
	default:
		return 0
	}
}

// EnforceMinMode rejects downgrade attempts below the configured minimum policy.
func EnforceMinMode(requested, minimum crypto.Mode) bool {
	return ModeRank(requested) >= ModeRank(minimum)
}