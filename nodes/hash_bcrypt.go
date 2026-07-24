package nodes

import (
	"context"
	"errors"

	"christiangeorgelucas/password-hash-tools/axiom"
	gen "christiangeorgelucas/password-hash-tools/gen"

	"golang.org/x/crypto/bcrypt"
)

// HashBcrypt derives a password hash using bcrypt. Unlike this package's
// other three hashers, bcrypt generates its own random salt internally (the
// reference algorithm gives callers no salt-injection point), so repeated
// calls with the same password produce a different `phc_hash` every time —
// VerifyBcrypt against any of them still succeeds.
func HashBcrypt(ctx context.Context, ax axiom.Context, input *gen.HashBcryptInput) (*gen.PasswordHash, error) {
	cost := int(input.GetCost())
	if cost == 0 {
		cost = bcrypt.DefaultCost
	}
	if cost < bcrypt.MinCost || cost > bcrypt.MaxCost {
		return &gen.PasswordHash{Error: "INVALID_PARAMS"}, nil
	}

	hashBytes, err := bcrypt.GenerateFromPassword([]byte(input.GetPassword()), cost)
	if err != nil {
		if errors.Is(err, bcrypt.ErrPasswordTooLong) {
			return &gen.PasswordHash{Error: "PASSWORD_TOO_LONG"}, nil
		}
		return &gen.PasswordHash{Error: "INVALID_PARAMS"}, nil
	}

	return &gen.PasswordHash{
		Algorithm: "bcrypt",
		PhcHash:   string(hashBytes),
	}, nil
}
