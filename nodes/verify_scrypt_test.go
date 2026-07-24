package nodes_test

import (
	"context"
	"testing"

	gen "christiangeorgelucas/password-hash-tools/gen"
	"christiangeorgelucas/password-hash-tools/nodes"
)

func TestVerifyScrypt_OracleVector(t *testing.T) {
	// Build our own PHC-style string embedding the RFC 7914 vector's raw
	// key — the KDF math is independently verified (the vector comes from
	// the RFC, not our code); the wrapper here is only base64/format glue.
	ax := newTestContext(t)
	hashed, err := nodes.HashScrypt(context.Background(), ax, &gen.HashScryptInput{
		Password: scryptOraclePassword, Salt: scryptOracleSaltB64, SaltEncoding: "base64",
		N: 1024, R: 8, P: 16, KeyLen: 64,
	})
	if err != nil || hashed.GetHashHex() != scryptOracleHex {
		t.Fatalf("setup failed to reproduce RFC 7914 vector: err=%v hex=%s", err, hashed.GetHashHex())
	}

	correct, err := nodes.VerifyScrypt(context.Background(), ax, &gen.VerifyInput{Password: scryptOraclePassword, PhcHash: hashed.GetPhcHash()})
	if err != nil {
		t.Fatal(err)
	}
	if !correct.GetMatches() {
		t.Errorf("expected match against RFC-7914-vector-backed hash, got %+v", correct)
	}

	wrong, err := nodes.VerifyScrypt(context.Background(), ax, &gen.VerifyInput{Password: "wrong password", PhcHash: hashed.GetPhcHash()})
	if err != nil {
		t.Fatal(err)
	}
	if wrong.GetMatches() || wrong.GetError() != "" {
		t.Errorf("expected clean non-match for wrong password, got matches=%v error=%q", wrong.GetMatches(), wrong.GetError())
	}
}

func TestVerifyScrypt_RoundTrip(t *testing.T) {
	ax := newTestContext(t)
	hashed, err := nodes.HashScrypt(context.Background(), ax, &gen.HashScryptInput{
		Password: "round trip pw", Salt: "MTIzNDU2Nzg5MGFiY2RlZg==", SaltEncoding: "base64", N: 16, R: 1, P: 1, KeyLen: 16,
	})
	if err != nil || hashed.GetError() != "" {
		t.Fatalf("setup HashScrypt failed: err=%v nodeErr=%s", err, hashed.GetError())
	}
	res, err := nodes.VerifyScrypt(context.Background(), ax, &gen.VerifyInput{Password: "round trip pw", PhcHash: hashed.GetPhcHash()})
	if err != nil {
		t.Fatal(err)
	}
	if !res.GetMatches() {
		t.Errorf("expected round-trip match, got %+v", res)
	}
}

func TestVerifyScrypt_WrongAlgorithm(t *testing.T) {
	ax := newTestContext(t)
	res, err := nodes.VerifyScrypt(context.Background(), ax, &gen.VerifyInput{Password: "pw", PhcHash: argon2idOraclePhc})
	if err != nil {
		t.Fatal(err)
	}
	if res.GetError() != "WRONG_ALGORITHM" {
		t.Errorf("error = %q, want WRONG_ALGORITHM", res.GetError())
	}
}

func TestVerifyScrypt_UnknownFormat(t *testing.T) {
	ax := newTestContext(t)
	res, err := nodes.VerifyScrypt(context.Background(), ax, &gen.VerifyInput{Password: "pw", PhcHash: "garbage"})
	if err != nil {
		t.Fatal(err)
	}
	if res.GetError() != "UNKNOWN_HASH_FORMAT" {
		t.Errorf("error = %q, want UNKNOWN_HASH_FORMAT", res.GetError())
	}
}

func TestVerifyScrypt_EmptyInput(t *testing.T) {
	ax := newTestContext(t)
	res, err := nodes.VerifyScrypt(context.Background(), ax, &gen.VerifyInput{Password: "pw", PhcHash: ""})
	if err != nil {
		t.Fatal(err)
	}
	if res.GetError() != "EMPTY_INPUT" {
		t.Errorf("error = %q, want EMPTY_INPUT", res.GetError())
	}
}
