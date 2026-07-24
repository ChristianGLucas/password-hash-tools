package nodes_test

import (
	"context"
	"testing"

	gen "christiangeorgelucas/password-hash-tools/gen"
	"christiangeorgelucas/password-hash-tools/nodes"
)

func TestVerifyBcrypt_OracleVector(t *testing.T) {
	ax := newTestContext(t)

	correct, err := nodes.VerifyBcrypt(context.Background(), ax, &gen.VerifyInput{Password: bcryptOraclePassword, PhcHash: bcryptOracleHash})
	if err != nil {
		t.Fatal(err)
	}
	if !correct.GetMatches() || correct.GetError() != "" {
		t.Errorf("expected match against python-bcrypt-produced hash, got matches=%v error=%q", correct.GetMatches(), correct.GetError())
	}

	wrong, err := nodes.VerifyBcrypt(context.Background(), ax, &gen.VerifyInput{Password: "wrong password", PhcHash: bcryptOracleHash})
	if err != nil {
		t.Fatal(err)
	}
	if wrong.GetMatches() || wrong.GetError() != "" {
		t.Errorf("expected clean non-match for wrong password, got matches=%v error=%q", wrong.GetMatches(), wrong.GetError())
	}
}

func TestVerifyBcrypt_RoundTrip(t *testing.T) {
	ax := newTestContext(t)
	hashed, err := nodes.HashBcrypt(context.Background(), ax, &gen.HashBcryptInput{Password: "round trip pw", Cost: 4})
	if err != nil || hashed.GetError() != "" {
		t.Fatalf("setup HashBcrypt failed: err=%v nodeErr=%s", err, hashed.GetError())
	}
	res, err := nodes.VerifyBcrypt(context.Background(), ax, &gen.VerifyInput{Password: "round trip pw", PhcHash: hashed.GetPhcHash()})
	if err != nil {
		t.Fatal(err)
	}
	if !res.GetMatches() {
		t.Errorf("expected round-trip match, got %+v", res)
	}
}

func TestVerifyBcrypt_WrongAlgorithm(t *testing.T) {
	ax := newTestContext(t)
	res, err := nodes.VerifyBcrypt(context.Background(), ax, &gen.VerifyInput{Password: "pw", PhcHash: argon2idOraclePhc})
	if err != nil {
		t.Fatal(err)
	}
	if res.GetError() != "WRONG_ALGORITHM" {
		t.Errorf("error = %q, want WRONG_ALGORITHM", res.GetError())
	}
	if res.GetAlgorithm() != "argon2id" {
		t.Errorf("algorithm = %q, want argon2id (the detected family)", res.GetAlgorithm())
	}
}

func TestVerifyBcrypt_UnknownFormat(t *testing.T) {
	ax := newTestContext(t)
	res, err := nodes.VerifyBcrypt(context.Background(), ax, &gen.VerifyInput{Password: "pw", PhcHash: "not-a-hash-at-all"})
	if err != nil {
		t.Fatal(err)
	}
	if res.GetError() != "UNKNOWN_HASH_FORMAT" {
		t.Errorf("error = %q, want UNKNOWN_HASH_FORMAT", res.GetError())
	}
}

func TestVerifyBcrypt_MalformedBcryptPrefix(t *testing.T) {
	// Has a recognized bcrypt prefix but is truncated/corrupt.
	ax := newTestContext(t)
	res, err := nodes.VerifyBcrypt(context.Background(), ax, &gen.VerifyInput{Password: "pw", PhcHash: "$2b$10$tooshort"})
	if err != nil {
		t.Fatal(err)
	}
	if res.GetError() != "UNKNOWN_HASH_FORMAT" {
		t.Errorf("error = %q, want UNKNOWN_HASH_FORMAT", res.GetError())
	}
}

func TestVerifyBcrypt_EmptyInput(t *testing.T) {
	ax := newTestContext(t)
	res, err := nodes.VerifyBcrypt(context.Background(), ax, &gen.VerifyInput{Password: "pw", PhcHash: ""})
	if err != nil {
		t.Fatal(err)
	}
	if res.GetError() != "EMPTY_INPUT" {
		t.Errorf("error = %q, want EMPTY_INPUT", res.GetError())
	}
}
