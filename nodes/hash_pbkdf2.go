package nodes

import (
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"hash"
	"strings"

	"christiangeorgelucas/password-hash-tools/axiom"
	gen "christiangeorgelucas/password-hash-tools/gen"

	"golang.org/x/crypto/pbkdf2"
)

// pbkdf2HashFunc resolves a caller-supplied hash algorithm name (case-
// insensitive; '-'/'_' equivalent) to its constructor and normalized name.
// Defaults to sha256 when empty.
func pbkdf2HashFunc(name string) (func() hash.Hash, string, bool) {
	norm := strings.ToLower(strings.NewReplacer("-", "", "_", "").Replace(name))
	switch norm {
	case "", "sha256":
		return sha256.New, "sha256", true
	case "sha1":
		return sha1.New, "sha1", true
	case "sha384":
		return sha512.New384, "sha384", true
	case "sha512":
		return sha512.New, "sha512", true
	default:
		return nil, "", false
	}
}

// HashPbkdf2 derives a password hash using PBKDF2-HMAC (RFC 8018) with a
// caller-supplied salt, iteration count, and underlying hash, returning this
// package's own documented PHC-style string plus the raw derived key.
// Deterministic: the same password, salt, and parameters always produce the
// same output.
func HashPbkdf2(ctx context.Context, ax axiom.Context, input *gen.HashPbkdf2Input) (*gen.PasswordHash, error) {
	salt, errTok := decodeSalt(input.GetSalt(), input.GetSaltEncoding())
	if errTok != "" {
		return &gen.PasswordHash{Error: errTok}, nil
	}
	if len(salt) == 0 {
		return &gen.PasswordHash{Error: "EMPTY_SALT"}, nil
	}

	hf, hfName, ok := pbkdf2HashFunc(input.GetHashAlgorithm())
	if !ok {
		return &gen.PasswordHash{Error: "UNKNOWN_HASH_ALGORITHM"}, nil
	}

	iterations := input.GetIterations()
	if iterations == 0 {
		iterations = 600000
	}
	keyLen := input.GetKeyLen()
	if keyLen == 0 {
		keyLen = 32
	}

	hashBytes := pbkdf2.Key([]byte(input.GetPassword()), salt, int(iterations), int(keyLen), hf)

	return &gen.PasswordHash{
		Algorithm:  "pbkdf2-" + hfName,
		PhcHash:    encodePbkdf2PHC(hfName, iterations, salt, hashBytes),
		HashHex:    hex.EncodeToString(hashBytes),
		HashBase64: b64std(hashBytes),
		SaltBase64: b64std(salt),
	}, nil
}
