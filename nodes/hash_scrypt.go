package nodes

import (
	"context"
	"encoding/hex"

	"christiangeorgelucas/password-hash-tools/axiom"
	gen "christiangeorgelucas/password-hash-tools/gen"

	"golang.org/x/crypto/scrypt"
)

// HashScrypt derives a password hash using scrypt (RFC 7914) with a
// caller-supplied salt and cost parameters, returning this package's own
// documented PHC-style string plus the raw derived key. Deterministic: the
// same password, salt, and parameters always produce the same output.
func HashScrypt(ctx context.Context, ax axiom.Context, input *gen.HashScryptInput) (*gen.PasswordHash, error) {
	salt, errTok := decodeSalt(input.GetSalt(), input.GetSaltEncoding())
	if errTok != "" {
		return &gen.PasswordHash{Error: errTok}, nil
	}
	if len(salt) == 0 {
		return &gen.PasswordHash{Error: "EMPTY_SALT"}, nil
	}

	n := input.GetN()
	if n == 0 {
		n = 16384
	}
	r := input.GetR()
	if r == 0 {
		r = 8
	}
	p := input.GetP()
	if p == 0 {
		p = 1
	}
	keyLen := input.GetKeyLen()
	if keyLen == 0 {
		keyLen = 32
	}

	hash, err := scrypt.Key([]byte(input.GetPassword()), salt, int(n), int(r), int(p), int(keyLen))
	if err != nil {
		return &gen.PasswordHash{Error: "INVALID_PARAMS"}, nil
	}

	return &gen.PasswordHash{
		Algorithm:  "scrypt",
		PhcHash:    encodeScryptPHC(n, r, p, salt, hash),
		HashHex:    hex.EncodeToString(hash),
		HashBase64: b64std(hash),
		SaltBase64: b64std(salt),
	}, nil
}
