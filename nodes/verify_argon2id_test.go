package nodes_test

import (
	"context"
	"testing"

	gen "christiangeorgelucas/password-hash-tools/gen"
	"christiangeorgelucas/password-hash-tools/nodes"
)

func TestVerifyArgon2id_OracleVector(t *testing.T) {
	ax := newTestContext(t)

	correct, err := nodes.VerifyArgon2id(context.Background(), ax, &gen.VerifyInput{
		Password: argon2idOraclePassword, PhcHash: argon2idOraclePhc,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !correct.GetMatches() || correct.GetError() != "" {
		t.Errorf("expected match against argon2-cffi-produced hash, got matches=%v error=%q", correct.GetMatches(), correct.GetError())
	}

	wrong, err := nodes.VerifyArgon2id(context.Background(), ax, &gen.VerifyInput{
		Password: "definitely the wrong password", PhcHash: argon2idOraclePhc,
	})
	if err != nil {
		t.Fatal(err)
	}
	if wrong.GetMatches() || wrong.GetError() != "" {
		t.Errorf("expected clean non-match for wrong password, got matches=%v error=%q", wrong.GetMatches(), wrong.GetError())
	}
}

func TestVerifyArgon2id_RoundTrip(t *testing.T) {
	ax := newTestContext(t)
	hashed, err := nodes.HashArgon2id(context.Background(), ax, &gen.HashArgon2IdInput{
		Password: "round trip pw", Salt: "MTIzNDU2Nzg5MGFiY2RlZg==", SaltEncoding: "base64",
		MemoryKib: 1024, Iterations: 1, Parallelism: 1, KeyLen: 16,
	})
	if err != nil || hashed.GetError() != "" {
		t.Fatalf("setup HashArgon2id failed: err=%v nodeErr=%s", err, hashed.GetError())
	}
	res, err := nodes.VerifyArgon2id(context.Background(), ax, &gen.VerifyInput{Password: "round trip pw", PhcHash: hashed.GetPhcHash()})
	if err != nil {
		t.Fatal(err)
	}
	if !res.GetMatches() {
		t.Errorf("expected round-trip match, got %+v", res)
	}
}

func TestVerifyArgon2id_WrongAlgorithm(t *testing.T) {
	ax := newTestContext(t)
	res, err := nodes.VerifyArgon2id(context.Background(), ax, &gen.VerifyInput{
		Password: "pw", PhcHash: "$2b$10$Knc/w8tefbipCo7iWNBr/.9AN/orMuHfIIBAhpORRTGtvwljGbT0K",
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.GetError() != "WRONG_ALGORITHM" {
		t.Errorf("error = %q, want WRONG_ALGORITHM", res.GetError())
	}
	if res.GetAlgorithm() != "bcrypt" {
		t.Errorf("algorithm = %q, want bcrypt (the detected family)", res.GetAlgorithm())
	}
}

func TestVerifyArgon2id_UnknownFormat(t *testing.T) {
	ax := newTestContext(t)
	res, err := nodes.VerifyArgon2id(context.Background(), ax, &gen.VerifyInput{Password: "pw", PhcHash: "not-a-hash-at-all"})
	if err != nil {
		t.Fatal(err)
	}
	if res.GetError() != "UNKNOWN_HASH_FORMAT" {
		t.Errorf("error = %q, want UNKNOWN_HASH_FORMAT", res.GetError())
	}
}

func TestVerifyArgon2id_EmptyInput(t *testing.T) {
	ax := newTestContext(t)
	res, err := nodes.VerifyArgon2id(context.Background(), ax, &gen.VerifyInput{Password: "pw", PhcHash: ""})
	if err != nil {
		t.Fatal(err)
	}
	if res.GetError() != "EMPTY_INPUT" {
		t.Errorf("error = %q, want EMPTY_INPUT", res.GetError())
	}
}
