package crypto

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/cloudflare/circl/kem"
	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
	"golang.org/x/crypto/hkdf"
)

// ServerHello is returned by the gateway during step 1 of the handshake.
type ServerHello struct {
	SessionID         string          `json:"session_id"`
	Mode              Mode            `json:"mode"`
	ServerClassicalPK []byte          `json:"server_classical_pk,omitempty"`
	ServerPQCPK       []byte          `json:"server_pqc_pk,omitempty"`
	Signatures        SignatureBundle `json:"signatures"`
}

// ClientFinish is sent by the client to complete key agreement.
type ClientFinish struct {
	SessionID         string `json:"session_id"`
	Mode              Mode   `json:"mode"`
	ClientClassicalPK []byte `json:"client_classical_pk,omitempty"`
	PQCCiphertext     []byte `json:"pqc_ciphertext,omitempty"`
}

// ServerHandshakeState stores ephemeral private keys until the handshake completes.
type ServerHandshakeState struct {
	SessionID     string
	Mode          Mode
	classicalPriv *ecdh.PrivateKey
	pqcPriv       kem.PrivateKey
}

// HandshakeSizes reports exact wire overhead for benchmarking.
type HandshakeSizes struct {
	ServerPublicKeyBytes int
	SignatureBytes       int
	ClientReplyBytes     int
	TotalBytes           int
}

// BuildTranscript produces a domain-separated transcript bound to the session and mode.
func BuildTranscript(sessionID string, mode Mode, classicalPK, pqcPK []byte) []byte {
	var buf bytes.Buffer
	writeField(&buf, []byte("pqc-api-gateway-v1"))
	writeField(&buf, []byte(sessionID))
	writeField(&buf, []byte(mode))
	writeField(&buf, classicalPK)
	writeField(&buf, pqcPK)
	return buf.Bytes()
}

func writeField(buf *bytes.Buffer, b []byte) {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(b)))
	buf.Write(lenBuf[:])
	buf.Write(b)
}

// StartServerHandshake generates ephemeral key material and signs the ServerHello.
func StartServerHandshake(sessionID string, mode Mode, identity *IdentityKeys) (*ServerHello, *ServerHandshakeState, error) {
	state := &ServerHandshakeState{
		SessionID: sessionID,
		Mode:      mode,
	}
	hello := &ServerHello{
		SessionID: sessionID,
		Mode:      mode,
	}

	if mode == ModeClassical || mode == ModeHybrid {
		priv, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, fmt.Errorf("generate X25519 key: %w", err)
		}
		state.classicalPriv = priv
		hello.ServerClassicalPK = priv.PublicKey().Bytes()
	}

	if mode == ModeHybrid || mode == ModeFullPQC {
		scheme := mlkem768.Scheme()
		pk, sk, err := scheme.GenerateKeyPair()
		if err != nil {
			return nil, nil, fmt.Errorf("generate ML-KEM-768 keypair: %w", err)
		}
		pkBytes, err := pk.MarshalBinary()
		if err != nil {
			return nil, nil, fmt.Errorf("marshal ML-KEM-768 public key: %w", err)
		}
		state.pqcPriv = sk
		hello.ServerPQCPK = pkBytes
	}

	transcript := BuildTranscript(sessionID, mode, hello.ServerClassicalPK, hello.ServerPQCPK)
	sigs, err := identity.Sign(mode, transcript)
	if err != nil {
		return nil, nil, err
	}
	hello.Signatures = sigs

	return hello, state, nil
}

// ClientRespond verifies the gateway's signature and derives the AES-256 session key.
func ClientRespond(hello *ServerHello, trustedServerPub IdentityPublicKeys) (*ClientFinish, []byte, error) {
	transcript := BuildTranscript(hello.SessionID, hello.Mode, hello.ServerClassicalPK, hello.ServerPQCPK)
	if err := VerifyTranscript(trustedServerPub, hello.Mode, transcript, hello.Signatures); err != nil {
		return nil, nil, fmt.Errorf("server authentication failed: %w", err)
	}

	finish := &ClientFinish{
		SessionID: hello.SessionID,
		Mode:      hello.Mode,
	}

	var classicalSS, pqcSS []byte

	if hello.Mode == ModeClassical || hello.Mode == ModeHybrid {
		serverECPub, err := ecdh.X25519().NewPublicKey(hello.ServerClassicalPK)
		if err != nil {
			return nil, nil, fmt.Errorf("invalid server X25519 key: %w", err)
		}
		clientECPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, fmt.Errorf("generate client X25519 key: %w", err)
		}
		ss, err := clientECPriv.ECDH(serverECPub)
		if err != nil {
			return nil, nil, fmt.Errorf("X25519 ECDH: %w", err)
		}
		classicalSS = ss
		finish.ClientClassicalPK = clientECPriv.PublicKey().Bytes()
	}

	if hello.Mode == ModeHybrid || hello.Mode == ModeFullPQC {
		scheme := mlkem768.Scheme()
		serverKEMPub, err := scheme.UnmarshalBinaryPublicKey(hello.ServerPQCPK)
		if err != nil {
			return nil, nil, fmt.Errorf("invalid server ML-KEM-768 key: %w", err)
		}
		ct, ss, err := scheme.Encapsulate(serverKEMPub)
		if err != nil {
			return nil, nil, fmt.Errorf("ML-KEM-768 encapsulate: %w", err)
		}
		pqcSS = ss
		finish.PQCCiphertext = ct
	}

	sessionKey, err := DeriveSessionKey(hello.Mode, hello.SessionID, classicalSS, pqcSS)
	if err != nil {
		return nil, nil, err
	}
	return finish, sessionKey, nil
}

// ServerFinalize completes key agreement using the client's reply.
func ServerFinalize(state *ServerHandshakeState, finish *ClientFinish) ([]byte, error) {
	if finish.Mode != state.Mode {
		return nil, errors.New("mode mismatch detected (possible downgrade attack)")
	}
	if finish.SessionID != state.SessionID {
		return nil, errors.New("session ID mismatch")
	}

	var classicalSS, pqcSS []byte

	if state.Mode == ModeClassical || state.Mode == ModeHybrid {
		clientECPub, err := ecdh.X25519().NewPublicKey(finish.ClientClassicalPK)
		if err != nil {
			return nil, fmt.Errorf("invalid client X25519 key: %w", err)
		}
		ss, err := state.classicalPriv.ECDH(clientECPub)
		if err != nil {
			return nil, fmt.Errorf("X25519 ECDH finalize: %w", err)
		}
		classicalSS = ss
	}

	if state.Mode == ModeHybrid || state.Mode == ModeFullPQC {
		scheme := mlkem768.Scheme()
		ss, err := scheme.Decapsulate(state.pqcPriv, finish.PQCCiphertext)
		if err != nil {
			return nil, fmt.Errorf("ML-KEM-768 decapsulate: %w", err)
		}
		pqcSS = ss
	}

	return DeriveSessionKey(state.Mode, state.SessionID, classicalSS, pqcSS)
}

// DeriveSessionKey securely combines classical and/or PQC shared secrets via HKDF-SHA256.
func DeriveSessionKey(mode Mode, sessionID string, classicalSS, pqcSS []byte) ([]byte, error) {
	var ikm []byte
	ikm = append(ikm, classicalSS...)
	ikm = append(ikm, pqcSS...)

	if len(ikm) == 0 {
		return nil, errors.New("empty shared secret input")
	}

	info := []byte(fmt.Sprintf("pqc-api-gateway:%s:%s", mode, sessionID))
	reader := hkdf.New(sha256.New, ikm, nil, info)

	key := make([]byte, SessionKeySize)
	if _, err := io.ReadFull(reader, key); err != nil {
		return nil, fmt.Errorf("HKDF derive: %w", err)
	}
	return key, nil
}

// MeasureSizes calculates the byte overhead of a completed handshake.
func MeasureSizes(hello *ServerHello, finish *ClientFinish) HandshakeSizes {
	pkBytes := len(hello.ServerClassicalPK) + len(hello.ServerPQCPK)
	sigBytes := hello.Signatures.Size()
	replyBytes := len(finish.ClientClassicalPK) + len(finish.PQCCiphertext)
	return HandshakeSizes{
		ServerPublicKeyBytes: pkBytes,
		SignatureBytes:       sigBytes,
		ClientReplyBytes:     replyBytes,
		TotalBytes:           pkBytes + sigBytes + replyBytes,
	}
}