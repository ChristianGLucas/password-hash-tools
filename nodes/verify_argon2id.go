package nodes

import (
	"context"
	"crypto/subtle"

	"christiangeorgelucas/password-hash-tools/axiom"
	gen "christiangeorgelucas/password-hash-tools/gen"

	"golang.org/x/crypto/argon2"
)

// VerifyArgon2id checks a candidate password against a stored Argon2id PHC
// string, recomputing the hash under the string's own embedded parameters
// and comparing in constant time. A wrong password is a clean non-match
// (matches=false, error empty), never an error.
func VerifyArgon2id(ctx context.Context, ax axiom.Context, input *gen.VerifyInput) (*gen.VerifyResult, error) {
	phc := input.GetPhcHash()
	if phc == "" {
		return &gen.VerifyResult{Error: "EMPTY_INPUT"}, nil
	}
	fam := detectAlgorithmFamily(phc)
	if fam != "argon2id" {
		if fam == "" {
			return &gen.VerifyResult{Error: "UNKNOWN_HASH_FORMAT"}, nil
		}
		return &gen.VerifyResult{Algorithm: fam, Error: "WRONG_ALGORITHM"}, nil
	}
	p, ok := parseArgon2idPHC(phc)
	if !ok {
		return &gen.VerifyResult{Error: "UNKNOWN_HASH_FORMAT"}, nil
	}
	computed := argon2.IDKey([]byte(input.GetPassword()), p.salt, p.iterations, p.memKiB, uint8(p.parallelism), uint32(len(p.hash)))
	matches := subtle.ConstantTimeCompare(computed, p.hash) == 1
	return &gen.VerifyResult{Matches: matches, Algorithm: "argon2id"}, nil
}
