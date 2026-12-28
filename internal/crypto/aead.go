package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
)

const SessionKeySize = 32 // AES-256

// Encrypt encrypts plaintext using AES-256-GCM and prepends a random 12-byte nonce.
func Encrypt(key, plaintext, aad []byte) ([]byte, error) {
	if len(key) != SessionKeySize {
		return nil, fmt.Errorf("invalid key size: got %d, want %d", len(key), SessionKeySize)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}

	return gcm.Seal(nonce, nonce, plaintext, aad), nil
}

// Decrypt extracts the leading nonce and decrypts an AES-256-GCM ciphertext.
func Decrypt(key, ciphertext, aad []byte) ([]byte, error) {
	if len(key) != SessionKeySize {
		return nil, fmt.Errorf("invalid key size: got %d, want %d", len(key), SessionKeySize)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonceSize := gcm.NonceSize()
	if len(ciphertext) < nonceSize {
		return nil, errors.New("ciphertext too short")
	}

	nonce, ct := ciphertext[:nonceSize], ciphertext[nonceSize:]
	plaintext, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, fmt.Errorf("decrypt failed (tampered payload or wrong key): %w", err)
	}
	return plaintext, nil
}