package nodes_test

import (
	"context"
	"testing"

	gen "christiangeorgelucas/password-hash-tools/gen"
	"christiangeorgelucas/password-hash-tools/nodes"
)

func TestVerifyPbkdf2_OracleVector(t *testing.T) {
	ax := newTestContext(t)
	hashed, err := nodes.HashPbkdf2(context.Background(), ax, &gen.HashPbkdf2Input{
		Password: pbkdf2OraclePassword, Salt: pbkdf2OracleSaltB64, SaltEncoding: "base64",
		Iterations: 4096, HashAlgorithm: "sha1", KeyLen: 20,
	})
	if err != nil || hashed.GetHashHex() != pbkdf2OracleHex4096Iter {
		t.Fatalf("setup failed to reproduce RFC 6070 vector: err=%v hex=%s", err, hashed.GetHashHex())
	}

	correct, err := nodes.VerifyPbkdf2(context.Background(), ax, &gen.VerifyInput{Password: pbkdf2OraclePassword, PhcHash: hashed.GetPhcHash()})
	if err != nil {
		t.Fatal(err)
	}
	if !correct.GetMatches() {
		t.Errorf("expected match against RFC-6070-vector-backed hash, got %+v", correct)
	}

	wrong, err := nodes.VerifyPbkdf2(context.Background(), ax, &gen.VerifyInput{Password: "wrong password", PhcHash: hashed.GetPhcHash()})
	if err != nil {
		t.Fatal(err)
	}
	if wrong.GetMatches() || wrong.GetError() != "" {
		t.Errorf("expected clean non-match for wrong password, got matches=%v error=%q", wrong.GetMatches(), wrong.GetError())
	}
}

func TestVerifyPbkdf2_RoundTrip(t *testing.T) {
	ax := newTestContext(t)
	hashed, err := nodes.HashPbkdf2(context.Background(), ax, &gen.HashPbkdf2Input{
		Password: "round trip pw", Salt: "MTIzNDU2Nzg5MGFiY2RlZg==", SaltEncoding: "base64", Iterations: 10, KeyLen: 16,
	})
	if err != nil || hashed.GetError() != "" {
		t.Fatalf("setup HashPbkdf2 failed: err=%v nodeErr=%s", err, hashed.GetError())
	}
	res, err := nodes.VerifyPbkdf2(context.Background(), ax, &gen.VerifyInput{Password: "round trip pw", PhcHash: hashed.GetPhcHash()})
	if err != nil {
		t.Fatal(err)
	}
	if !res.GetMatches() {
		t.Errorf("expected round-trip match, got %+v", res)
	}
}

func TestVerifyPbkdf2_WrongAlgorithm(t *testing.T) {
	ax := newTestContext(t)
	res, err := nodes.VerifyPbkdf2(context.Background(), ax, &gen.VerifyInput{Password: "pw", PhcHash: argon2idOraclePhc})
	if err != nil {
		t.Fatal(err)
	}
	if res.GetError() != "WRONG_ALGORITHM" {
		t.Errorf("error = %q, want WRONG_ALGORITHM", res.GetError())
	}
}

func TestVerifyPbkdf2_UnknownFormat(t *testing.T) {
	ax := newTestContext(t)
	res, err := nodes.VerifyPbkdf2(context.Background(), ax, &gen.VerifyInput{Password: "pw", PhcHash: "garbage"})
	if err != nil {
		t.Fatal(err)
	}
	if res.GetError() != "UNKNOWN_HASH_FORMAT" {
		t.Errorf("error = %q, want UNKNOWN_HASH_FORMAT", res.GetError())
	}
}

func TestVerifyPbkdf2_EmptyInput(t *testing.T) {
	ax := newTestContext(t)
	res, err := nodes.VerifyPbkdf2(context.Background(), ax, &gen.VerifyInput{Password: "pw", PhcHash: ""})
	if err != nil {
		t.Fatal(err)
	}
	if res.GetError() != "EMPTY_INPUT" {
		t.Errorf("error = %q, want EMPTY_INPUT", res.GetError())
	}
}
