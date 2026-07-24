package nodes

import (
	"context"
	"encoding/hex"

	"christiangeorgelucas/password-hash-tools/axiom"
	gen "christiangeorgelucas/password-hash-tools/gen"

	"golang.org/x/crypto/argon2"
)

// HashArgon2id derives a password hash using Argon2id (RFC 9106) with a
// caller-supplied salt and cost parameters, returning a standard PHC-format
// string plus the raw derived key. Deterministic: the same password, salt,
// and parameters always produce the same output.
func HashArgon2id(ctx context.Context, ax axiom.Context, input *gen.HashArgon2IdInput) (*gen.PasswordHash, error) {
	salt, errTok := decodeSalt(input.GetSalt(), input.GetSaltEncoding())
	if errTok != "" {
		return &gen.PasswordHash{Error: errTok}, nil
	}
	if len(salt) == 0 {
		return &gen.PasswordHash{Error: "EMPTY_SALT"}, nil
	}
	if len(salt) < 8 {
		return &gen.PasswordHash{Error: "SALT_TOO_SHORT"}, nil
	}

	memKiB := input.GetMemoryKib()
	if memKiB == 0 {
		memKiB = 65536
	}
	iterations := input.GetIterations()
	if iterations == 0 {
		iterations = 3
	}
	parallelism := input.GetParallelism()
	if parallelism == 0 {
		parallelism = 4
	}
	if parallelism > 255 {
		return &gen.PasswordHash{Error: "INVALID_PARAMS"}, nil
	}
	keyLen := input.GetKeyLen()
	if keyLen == 0 {
		keyLen = 32
	}

	hash := argon2.IDKey([]byte(input.GetPassword()), salt, iterations, memKiB, uint8(parallelism), keyLen)

	return &gen.PasswordHash{
		Algorithm:  "argon2id",
		PhcHash:    encodeArgon2idPHC(memKiB, iterations, parallelism, salt, hash),
		HashHex:    hex.EncodeToString(hash),
		HashBase64: b64std(hash),
		SaltBase64: b64std(salt),
	}, nil
}
