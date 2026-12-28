package gateway

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"os"
	"sync"
	"time"

	"pqc-api-gateway/internal/crypto"
)

// Session holds an established post-handshake symmetric key.
type Session struct {
	ID        string
	Mode      crypto.Mode
	Key       []byte
	CreatedAt time.Time
}

// EncryptedEnvelope wraps base64-encoded AES-256-GCM ciphertext over HTTP JSON.
type EncryptedEnvelope struct {
	SessionID string `json:"session_id"`
	Mode      string `json:"mode"`
	Payload   string `json:"payload"`
}

// Gateway coordinates PQC handshakes, encrypted payload handling, and reverse proxying.
type Gateway struct {
	identity    *crypto.IdentityKeys
	publicKeys  crypto.IdentityPublicKeys
	defaultMode crypto.Mode
	backendURL  *url.URL
	proxy       *httputil.ReverseProxy

	mu       sync.RWMutex
	pending  map[string]*crypto.ServerHandshakeState
	sessions map[string]*Session
}

// NewGateway initializes the gateway with fresh signing keys and a backend target.
func NewGateway(backendRawURL string, defaultMode crypto.Mode) (*Gateway, error) {
	parsedURL, err := url.Parse(backendRawURL)
	if err != nil {
		return nil, fmt.Errorf("invalid backend URL: %w", err)
	}

	identity, err := crypto.GenerateIdentityKeys()
	if err != nil {
		return nil, fmt.Errorf("generate identity keys: %w", err)
	}

	pubKeys, err := identity.ExportPublicKeys()
	if err != nil {
		return nil, fmt.Errorf("export public keys: %w", err)
	}

	return &Gateway{
		identity:    identity,
		publicKeys:  pubKeys,
		defaultMode: defaultMode,
		backendURL:  parsedURL,
		proxy:       httputil.NewSingleHostReverseProxy(parsedURL),
		pending:     make(map[string]*crypto.ServerHandshakeState),
		sessions:    make(map[string]*Session),
	}, nil
}

// Handler returns the configured HTTP router with security and logging middleware.
func (g *Gateway) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", g.handleHealth)
	mux.HandleFunc("/keys", g.handleKeys)
	mux.HandleFunc("/handshake/init", g.handleHandshakeInit)
	mux.HandleFunc("/handshake/finish", g.handleHandshakeFinish)
	mux.HandleFunc("/proxy/", g.handleProxy)

	return RequestLogger(SecurityHeaders(mux))
}

func (g *Gateway) handleHealth(w http.ResponseWriter, r *http.Request) {
	g.mu.RLock()
	activeSessions := len(g.sessions)
	g.mu.RUnlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"status":          "ok",
		"default_mode":    g.defaultMode,
		"default_suite":   g.defaultMode.SuiteDescription(),
		"active_sessions": activeSessions,
	})
}

func (g *Gateway) handleKeys(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, g.publicKeys)
}

func (g *Gateway) handleHandshakeInit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}

	mode, err := ResolveMode(r, g.defaultMode)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if minRaw := os.Getenv("MIN_CRYPTO_MODE"); minRaw != "" {
		if minMode, err := crypto.ParseMode(minRaw); err == nil && !EnforceMinMode(mode, minMode) {
			writeJSON(w, http.StatusUpgradeRequired, map[string]string{
				"error": fmt.Sprintf("mode %q blocked by anti-downgrade policy (minimum: %q)", mode, minMode),
			})
			return
		}
	}	

	sessionID, err := randomSessionID()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "session ID generation failed"})
		return
	}

	hello, state, err := crypto.StartServerHandshake(sessionID, mode, g.identity)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	g.mu.Lock()
	g.pending[sessionID] = state
	g.mu.Unlock()

	writeJSON(w, http.StatusOK, hello)
}

func (g *Gateway) handleHandshakeFinish(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}

	var finish crypto.ClientFinish
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&finish); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON payload"})
		return
	}

	g.mu.Lock()
	state, exists := g.pending[finish.SessionID]
	if exists {
		delete(g.pending, finish.SessionID)
	}
	g.mu.Unlock()

	if !exists {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unknown or expired handshake session"})
		return
	}

	sessionKey, err := crypto.ServerFinalize(state, &finish)
	if err != nil {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error()})
		return
	}

	g.mu.Lock()
	g.sessions[state.SessionID] = &Session{
		ID:        state.SessionID,
		Mode:      state.Mode,
		Key:       sessionKey,
		CreatedAt: time.Now(),
	}
	g.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"status":     "established",
		"session_id": state.SessionID,
		"mode":       state.Mode,
		"suite":      state.Mode.SuiteDescription(),
	})
}

func (g *Gateway) handleProxy(w http.ResponseWriter, r *http.Request) {
	sessionID := r.Header.Get(HeaderSessionID)
	if sessionID == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "missing X-Session-ID header"})
		return
	}

	g.mu.RLock()
	sess, ok := g.sessions[sessionID]
	g.mu.RUnlock()
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid or expired session"})
		return
	}

	aad := []byte(string(sess.Mode))

	// Decrypt incoming request body when present.
	var plaintextBody []byte
	if r.Body != nil {
		rawBody, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "failed reading request body"})
			return
		}
		if len(bytes.TrimSpace(rawBody)) > 0 {
			var env EncryptedEnvelope
			if err := json.Unmarshal(rawBody, &env); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "expected EncryptedEnvelope JSON"})
				return
			}
			ct, err := base64.StdEncoding.DecodeString(env.Payload)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid base64 payload"})
				return
			}
			pt, err := crypto.Decrypt(sess.Key, ct, aad)
			if err != nil {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "request decryption failed"})
				return
			}
			plaintextBody = pt
		}
	}

	// Build upstream request to the backend microservice.
	targetPath := strings.TrimPrefix(r.URL.Path, "/proxy")
	if targetPath == "" {
		targetPath = "/"
	}
	upstreamURL := g.backendURL.ResolveReference(&url.URL{Path: targetPath, RawQuery: r.URL.RawQuery})

	upReq, err := http.NewRequestWithContext(r.Context(), r.Method, upstreamURL.String(), bytes.NewReader(plaintextBody))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to build upstream request"})
		return
	}
	upReq.Header.Set("Content-Type", "application/json")
	upReq.Header.Set("X-PQC-Mode", string(sess.Mode))
	upReq.Header.Set("X-PQC-Verified", "true")

	client := &http.Client{Timeout: 10 * time.Second}
	upResp, err := client.Do(upReq)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "backend service unavailable"})
		return
	}
	defer upResp.Body.Close()

	respPlain, err := io.ReadAll(io.LimitReader(upResp.Body, 4<<20))
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "failed reading backend response"})
		return
	}

	respCipher, err := crypto.Encrypt(sess.Key, respPlain, aad)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "response encryption failed"})
		return
	}

	writeJSON(w, upResp.StatusCode, EncryptedEnvelope{
		SessionID: sess.ID,
		Mode:      string(sess.Mode),
		Payload:   base64.StdEncoding.EncodeToString(respCipher),
	})
}

func randomSessionID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}