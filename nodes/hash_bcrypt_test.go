package nodes_test

import (
	"context"
	"strings"
	"testing"

	gen "christiangeorgelucas/password-hash-tools/gen"
	"christiangeorgelucas/password-hash-tools/nodes"
)

func TestHashBcrypt_RandomSaltEachCall(t *testing.T) {
	ax := newTestContext(t)
	input := &gen.HashBcryptInput{Password: "same password", Cost: 4} // cost 4 = fast, for test speed
	got1, err := nodes.HashBcrypt(context.Background(), ax, input)
	if err != nil {
		t.Fatal(err)
	}
	got2, err := nodes.HashBcrypt(context.Background(), ax, input)
	if err != nil {
		t.Fatal(err)
	}
	if got1.GetPhcHash() == "" || got2.GetPhcHash() == "" {
		t.Fatal("expected non-empty hashes")
	}
	if got1.GetPhcHash() == got2.GetPhcHash() {
		t.Errorf("expected different hashes for two calls (bcrypt generates its own random salt), got identical: %s", got1.GetPhcHash())
	}
	// Both must still verify correctly against the same password.
	for _, h := range []string{got1.GetPhcHash(), got2.GetPhcHash()} {
		vr, err := nodes.VerifyBcrypt(context.Background(), ax, &gen.VerifyInput{Password: "same password", PhcHash: h})
		if err != nil {
			t.Fatal(err)
		}
		if !vr.GetMatches() {
			t.Errorf("expected %s to verify against its own password", h)
		}
	}
}

func TestHashBcrypt_Defaults(t *testing.T) {
	ax := newTestContext(t)
	got, err := nodes.HashBcrypt(context.Background(), ax, &gen.HashBcryptInput{Password: "pw"}) // cost left 0
	if err != nil {
		t.Fatal(err)
	}
	if got.GetError() != "" {
		t.Fatalf("unexpected error: %s", got.GetError())
	}
	if !strings.HasPrefix(got.GetPhcHash(), "$2a$10$") {
		t.Errorf("expected default cost 10 baked into hash prefix $2a$10$, got %q", got.GetPhcHash())
	}
	if got.GetAlgorithm() != "bcrypt" {
		t.Errorf("algorithm = %q, want bcrypt", got.GetAlgorithm())
	}
	// bcrypt has no separable raw key in this package.
	if got.GetHashHex() != "" || got.GetHashBase64() != "" || got.GetSaltBase64() != "" {
		t.Errorf("expected empty hash_hex/hash_base64/salt_base64 for bcrypt, got hex=%q b64=%q salt=%q", got.GetHashHex(), got.GetHashBase64(), got.GetSaltBase64())
	}
}

func TestHashBcrypt_InvalidCost(t *testing.T) {
	ax := newTestContext(t)
	got, err := nodes.HashBcrypt(context.Background(), ax, &gen.HashBcryptInput{Password: "pw", Cost: 100})
	if err != nil {
		t.Fatal(err)
	}
	if got.GetError() != "INVALID_PARAMS" {
		t.Errorf("error = %q, want INVALID_PARAMS", got.GetError())
	}
}

func TestHashBcrypt_PasswordTooLong(t *testing.T) {
	ax := newTestContext(t)
	longPw := strings.Repeat("a", 73) // bcrypt's limit is 72 bytes
	got, err := nodes.HashBcrypt(context.Background(), ax, &gen.HashBcryptInput{Password: longPw, Cost: 4})
	if err != nil {
		t.Fatal(err)
	}
	if got.GetError() != "PASSWORD_TOO_LONG" {
		t.Errorf("error = %q, want PASSWORD_TOO_LONG", got.GetError())
	}
}

// Independent-oracle vector: produced by Python's `bcrypt` package (libbcrypt
// bindings), NOT by this package's Go code. Self-verified with checkpw
// before being pasted here (see the retrospective for the generation
// script).
const (
	bcryptOraclePassword = "Tr0ub4dor&3"
	bcryptOracleHash     = "$2b$10$uqfioCjn1oePNqKIqbKT6eAZUKJbR4aX2sNgt2FFYGTBGjIQd9uie"
)

func TestHashBcrypt_InteropWithIndependentOracleHash(t *testing.T) {
	// This is a VerifyBcrypt-side check (there is nothing to "hash" here —
	// we assert our Go bcrypt correctly reads a hash from a different
	// bcrypt implementation), grouped here since it documents HashBcrypt's
	// interop claim ("native crypt string, interoperable with any bcrypt
	// implementation").
	ax := newTestContext(t)
	res, err := nodes.VerifyBcrypt(context.Background(), ax, &gen.VerifyInput{Password: bcryptOraclePassword, PhcHash: bcryptOracleHash})
	if err != nil {
		t.Fatal(err)
	}
	if !res.GetMatches() {
		t.Errorf("expected match against python-bcrypt-produced hash, got %+v", res)
	}
}
