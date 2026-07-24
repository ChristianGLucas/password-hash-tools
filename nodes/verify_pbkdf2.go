package nodes

import (
	"context"
	"crypto/subtle"

	"christiangeorgelucas/password-hash-tools/axiom"
	gen "christiangeorgelucas/password-hash-tools/gen"

	"golang.org/x/crypto/pbkdf2"
)

// VerifyPbkdf2 checks a candidate password against a stored PBKDF2-HMAC hash
// string, recomputing the hash under the string's own embedded parameters
// and comparing in constant time. A wrong password is a clean non-match
// (matches=false, error empty), never an error.
func VerifyPbkdf2(ctx context.Context, ax axiom.Context, input *gen.VerifyInput) (*gen.VerifyResult, error) {
	phc := input.GetPhcHash()
	if phc == "" {
		return &gen.VerifyResult{Error: "EMPTY_INPUT"}, nil
	}
	fam := detectAlgorithmFamily(phc)
	if fam != "pbkdf2" {
		if fam == "" {
			return &gen.VerifyResult{Error: "UNKNOWN_HASH_FORMAT"}, nil
		}
		return &gen.VerifyResult{Algorithm: fam, Error: "WRONG_ALGORITHM"}, nil
	}
	p, ok := parsePbkdf2PHC(phc)
	if !ok {
		return &gen.VerifyResult{Error: "UNKNOWN_HASH_FORMAT"}, nil
	}
	hf, _, ok := pbkdf2HashFunc(p.hashName)
	if !ok {
		return &gen.VerifyResult{Algorithm: "pbkdf2", Error: "UNKNOWN_HASH_FORMAT"}, nil
	}
	computed := pbkdf2.Key([]byte(input.GetPassword()), p.salt, int(p.iterations), len(p.hash), hf)
	matches := subtle.ConstantTimeCompare(computed, p.hash) == 1
	return &gen.VerifyResult{Matches: matches, Algorithm: "pbkdf2-" + p.hashName}, nil
}
