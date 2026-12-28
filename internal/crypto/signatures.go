package crypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// IdentityKeys holds the gateway's long-term signing keys (classical + PQC).
type IdentityKeys struct {
	ecdsaPriv *ecdsa.PrivateKey
	ecdsaPub  *ecdsa.PublicKey
	mldsaPriv *mldsa65.PrivateKey
	mldsaPub  *mldsa65.PublicKey
}

// IdentityPublicKeys is shared with clients so they can authenticate the gateway.
type IdentityPublicKeys struct {
	ECDSAPublicKey []byte `json:"ecdsa_public_key"`
	MLDSAPublicKey []byte `json:"mldsa_public_key"`
}

// SignatureBundle carries mode-appropriate signatures over a handshake transcript.
type SignatureBundle struct {
	ClassicalSig []byte `json:"classical_sig,omitempty"`
	PQCSig       []byte `json:"pqc_sig,omitempty"`
}

// GenerateIdentityKeys creates fresh ECDSA P-256 and ML-DSA-65 signing keypairs.
func GenerateIdentityKeys() (*IdentityKeys, error) {
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ECDSA key: %w", err)
	}

	pqPub, pqPriv, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ML-DSA-65 key: %w", err)
	}

	return &IdentityKeys{
		ecdsaPriv: ecPriv,
		ecdsaPub:  &ecPriv.PublicKey,
		mldsaPriv: pqPriv,
		mldsaPub:  pqPub,
	}, nil
}

// ExportPublicKeys serializes both public keys for client verification.
func (k *IdentityKeys) ExportPublicKeys() (IdentityPublicKeys, error) {
	ecBytes, err := x509.MarshalPKIXPublicKey(k.ecdsaPub)
	if err != nil {
		return IdentityPublicKeys{}, fmt.Errorf("marshal ECDSA public key: %w", err)
	}

	pqBytes, err := k.mldsaPub.MarshalBinary()
	if err != nil {
		return IdentityPublicKeys{}, fmt.Errorf("marshal ML-DSA-65 public key: %w", err)
	}

	return IdentityPublicKeys{
		ECDSAPublicKey: ecBytes,
		MLDSAPublicKey: pqBytes,
	}, nil
}

// Sign signs the transcript according to the selected security mode.
func (k *IdentityKeys) Sign(mode Mode, transcript []byte) (SignatureBundle, error) {
	var bundle SignatureBundle

	if mode == ModeClassical || mode == ModeHybrid {
		digest := sha256.Sum256(transcript)
		sig, err := ecdsa.SignASN1(rand.Reader, k.ecdsaPriv, digest[:])
		if err != nil {
			return SignatureBundle{}, fmt.Errorf("ECDSA sign: %w", err)
		}
		bundle.ClassicalSig = sig
	}

	if mode == ModeHybrid || mode == ModeFullPQC {
		sig := make([]byte, mldsa65.SignatureSize)
		if err := mldsa65.SignTo(k.mldsaPriv, transcript, nil, false, sig); err != nil {
			return SignatureBundle{}, fmt.Errorf("ML-DSA-65 sign: %w", err)
		}
		bundle.PQCSig = sig
	}

	return bundle, nil
}

// VerifyTranscript verifies all required signatures for the given mode.
func VerifyTranscript(pub IdentityPublicKeys, mode Mode, transcript []byte, sigs SignatureBundle) error {
	if mode == ModeClassical || mode == ModeHybrid {
		if len(sigs.ClassicalSig) == 0 {
			return errors.New("missing required ECDSA signature")
		}
		parsed, err := x509.ParsePKIXPublicKey(pub.ECDSAPublicKey)
		if err != nil {
			return fmt.Errorf("parse ECDSA public key: %w", err)
		}
		ecPub, ok := parsed.(*ecdsa.PublicKey)
		if !ok {
			return errors.New("public key is not ECDSA")
		}
		digest := sha256.Sum256(transcript)
		if !ecdsa.VerifyASN1(ecPub, digest[:], sigs.ClassicalSig) {
			return errors.New("invalid ECDSA signature")
		}
	}

	if mode == ModeHybrid || mode == ModeFullPQC {
		if len(sigs.PQCSig) == 0 {
			return errors.New("missing required ML-DSA-65 signature")
		}
		var pqPub mldsa65.PublicKey
		if err := pqPub.UnmarshalBinary(pub.MLDSAPublicKey); err != nil {
			return fmt.Errorf("parse ML-DSA-65 public key: %w", err)
		}
		if !mldsa65.Verify(&pqPub, transcript, nil, sigs.PQCSig) {
			return errors.New("invalid ML-DSA-65 signature")
		}
	}

	return nil
}

// Size returns the combined signature payload size in bytes.
func (s SignatureBundle) Size() int {
	return len(s.ClassicalSig) + len(s.PQCSig)
}