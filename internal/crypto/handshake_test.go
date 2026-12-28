package crypto

import (
	"bytes"
	"fmt"
	"testing"
	"time"
)

func TestAllModesHandshakeAndAEAD(t *testing.T) {
	identity, err := GenerateIdentityKeys()
	if err != nil {
		t.Fatalf("GenerateIdentityKeys failed: %v", err)
	}
	trustedPub, err := identity.ExportPublicKeys()
	if err != nil {
		t.Fatalf("ExportPublicKeys failed: %v", err)
	}

	modes := []Mode{ModeClassical, ModeHybrid, ModeFullPQC}

	for _, mode := range modes {
		t.Run(string(mode), func(t *testing.T) {
			start := time.Now()

			hello, state, err := StartServerHandshake("sess-test-1", mode, identity)
			if err != nil {
				t.Fatalf("StartServerHandshake failed: %v", err)
			}

			finish, clientKey, err := ClientRespond(hello, trustedPub)
			if err != nil {
				t.Fatalf("ClientRespond failed: %v", err)
			}

			serverKey, err := ServerFinalize(state, finish)
			if err != nil {
				t.Fatalf("ServerFinalize failed: %v", err)
			}

			elapsed := time.Since(start)

			if !bytes.Equal(clientKey, serverKey) {
				t.Fatal("derived session keys do not match")
			}

			// Verify AES-256-GCM round-trip
			msg := []byte(`{"order_id": 42, "status": "quantum-safe"}`)
			aad := []byte(string(mode))

			ct, err := Encrypt(clientKey, msg, aad)
			if err != nil {
				t.Fatalf("Encrypt failed: %v", err)
			}
			pt, err := Decrypt(serverKey, ct, aad)
			if err != nil {
				t.Fatalf("Decrypt failed: %v", err)
			}
			if !bytes.Equal(msg, pt) {
				t.Fatal("decrypted plaintext mismatch")
			}

			sizes := MeasureSizes(hello, finish)
			fmt.Printf("[%s] time=%v | srvPK=%dB | sig=%dB | cliReply=%dB | total=%dB\n",
				mode, elapsed, sizes.ServerPublicKeyBytes, sizes.SignatureBytes, sizes.ClientReplyBytes, sizes.TotalBytes)
		})
	}
}

func TestTamperedSignatureRejected(t *testing.T) {
	identity, err := GenerateIdentityKeys()
	if err != nil {
		t.Fatalf("GenerateIdentityKeys failed: %v", err)
	}
	trustedPub, err := identity.ExportPublicKeys()
	if err != nil {
		t.Fatalf("ExportPublicKeys failed: %v", err)
	}

	hello, _, err := StartServerHandshake("sess-tamper", ModeHybrid, identity)
	if err != nil {
		t.Fatalf("StartServerHandshake failed: %v", err)
	}

	// Flip one bit in the PQC signature
	hello.Signatures.PQCSig[0] ^= 0xFF

	if _, _, err := ClientRespond(hello, trustedPub); err == nil {
		t.Fatal("expected ClientRespond to reject tampered ML-DSA-65 signature")
	}
}