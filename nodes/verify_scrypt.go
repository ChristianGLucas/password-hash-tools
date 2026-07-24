package nodes

import (
	"context"
	"crypto/subtle"

	"christiangeorgelucas/password-hash-tools/axiom"
	gen "christiangeorgelucas/password-hash-tools/gen"

	"golang.org/x/crypto/scrypt"
)

// VerifyScrypt checks a candidate password against a stored scrypt hash
// string, recomputing the hash under the string's own embedded parameters
// and comparing in constant time. A wrong password is a clean non-match
// (matches=false, error empty), never an error.
func VerifyScrypt(ctx context.Context, ax axiom.Context, input *gen.VerifyInput) (*gen.VerifyResult, error) {
	phc := input.GetPhcHash()
	if phc == "" {
		return &gen.VerifyResult{Error: "EMPTY_INPUT"}, nil
	}
	fam := detectAlgorithmFamily(phc)
	if fam != "scrypt" {
		if fam == "" {
			return &gen.VerifyResult{Error: "UNKNOWN_HASH_FORMAT"}, nil
		}
		return &gen.VerifyResult{Algorithm: fam, Error: "WRONG_ALGORITHM"}, nil
	}
	p, ok := parseScryptPHC(phc)
	if !ok {
		return &gen.VerifyResult{Error: "UNKNOWN_HASH_FORMAT"}, nil
	}
	computed, err := scrypt.Key([]byte(input.GetPassword()), p.salt, int(p.n), int(p.r), int(p.p), len(p.hash))
	if err != nil {
		return &gen.VerifyResult{Algorithm: "scrypt", Error: "UNKNOWN_HASH_FORMAT"}, nil
	}
	matches := subtle.ConstantTimeCompare(computed, p.hash) == 1
	return &gen.VerifyResult{Matches: matches, Algorithm: "scrypt"}, nil
}
