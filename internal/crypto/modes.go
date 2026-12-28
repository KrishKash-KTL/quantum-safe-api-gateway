package crypto

import (
	"fmt"
	"strings"
)

// Mode represents the cryptographic security level negotiated for a session.
type Mode string

const (
	ModeClassical Mode = "classical"
	ModeHybrid    Mode = "hybrid"
	ModeFullPQC   Mode = "full-pqc"
)

// ParseMode validates and normalizes a mode string from headers or config.
func ParseMode(raw string) (Mode, error) {
	switch Mode(strings.ToLower(strings.TrimSpace(raw))) {
	case ModeClassical:
		return ModeClassical, nil
	case ModeHybrid:
		return ModeHybrid, nil
	case ModeFullPQC:
		return ModeFullPQC, nil
	default:
		return "", fmt.Errorf("unsupported crypto mode: %q (valid: classical, hybrid, full-pqc)", raw)
	}
}

// SuiteDescription returns a human-readable summary of the active algorithms.
func (m Mode) SuiteDescription() string {
	switch m {
	case ModeClassical:
		return "X25519 + ECDSA-P256 + AES-256-GCM"
	case ModeHybrid:
		return "X25519+ML-KEM-768 + ECDSA-P256+ML-DSA-65 + AES-256-GCM"
	case ModeFullPQC:
		return "ML-KEM-768 + ML-DSA-65 + AES-256-GCM"
	default:
		return "unknown"
	}
}