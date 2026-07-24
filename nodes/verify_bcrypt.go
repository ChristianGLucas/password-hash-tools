package nodes

import (
	"context"
	"errors"

	"christiangeorgelucas/password-hash-tools/axiom"
	gen "christiangeorgelucas/password-hash-tools/gen"

	"golang.org/x/crypto/bcrypt"
)

// VerifyBcrypt checks a candidate password against a stored bcrypt hash
// string ($2a$/$2b$/$2y$). bcrypt.CompareHashAndPassword performs the
// comparison in constant time internally. A wrong password is a clean
// non-match (matches=false, error empty), never an error.
func VerifyBcrypt(ctx context.Context, ax axiom.Context, input *gen.VerifyInput) (*gen.VerifyResult, error) {
	phc := input.GetPhcHash()
	if phc == "" {
		return &gen.VerifyResult{Error: "EMPTY_INPUT"}, nil
	}
	fam := detectAlgorithmFamily(phc)
	if fam != "bcrypt" {
		if fam == "" {
			return &gen.VerifyResult{Error: "UNKNOWN_HASH_FORMAT"}, nil
		}
		return &gen.VerifyResult{Algorithm: fam, Error: "WRONG_ALGORITHM"}, nil
	}

	err := bcrypt.CompareHashAndPassword([]byte(phc), []byte(input.GetPassword()))
	switch {
	case err == nil:
		return &gen.VerifyResult{Matches: true, Algorithm: "bcrypt"}, nil
	case errors.Is(err, bcrypt.ErrMismatchedHashAndPassword):
		return &gen.VerifyResult{Matches: false, Algorithm: "bcrypt"}, nil
	default:
		return &gen.VerifyResult{Algorithm: "bcrypt", Error: "UNKNOWN_HASH_FORMAT"}, nil
	}
}
