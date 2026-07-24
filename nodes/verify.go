package nodes

import (
	"context"

	"christiangeorgelucas/password-hash-tools/axiom"
	gen "christiangeorgelucas/password-hash-tools/gen"
)

// Verify checks a candidate password against a stored hash string,
// auto-detecting the algorithm (argon2id, bcrypt, scrypt, or pbkdf2) from
// the string's own prefix and dispatching to the matching per-algorithm
// verifier — for a caller that stores hashes from more than one algorithm
// (e.g. after migrating cost parameters) and doesn't want to track which
// produced which. A wrong password is a clean non-match (matches=false,
// error empty), never an error.
func Verify(ctx context.Context, ax axiom.Context, input *gen.VerifyInput) (*gen.VerifyResult, error) {
	phc := input.GetPhcHash()
	if phc == "" {
		return &gen.VerifyResult{Error: "EMPTY_INPUT"}, nil
	}
	switch detectAlgorithmFamily(phc) {
	case "argon2id":
		return VerifyArgon2id(ctx, ax, input)
	case "bcrypt":
		return VerifyBcrypt(ctx, ax, input)
	case "scrypt":
		return VerifyScrypt(ctx, ax, input)
	case "pbkdf2":
		return VerifyPbkdf2(ctx, ax, input)
	default:
		return &gen.VerifyResult{Error: "UNKNOWN_HASH_FORMAT"}, nil
	}
}
