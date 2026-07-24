package nodes_test

import (
	"context"
	"testing"

	gen "christiangeorgelucas/password-hash-tools/gen"
	"christiangeorgelucas/password-hash-tools/nodes"
)

func TestNeedsRehash_TrueWhenBelowTarget(t *testing.T) {
	ax := newTestContext(t)
	// argon2idOraclePhc was hashed at m=65536,t=3,p=4 — ask for a higher
	// memory target than it actually has.
	res, err := nodes.NeedsRehash(context.Background(), ax, &gen.NeedsRehashInput{
		PhcHash:      argon2idOraclePhc,
		TargetParams: map[string]string{"m": "131072"}, // double the actual 65536
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.GetNeedsRehash() {
		t.Errorf("expected needs_rehash=true when current m (65536) < target m (131072), got %+v", res)
	}
	if res.GetAlgorithm() != "argon2id" {
		t.Errorf("algorithm = %q, want argon2id", res.GetAlgorithm())
	}
	if res.GetCurrentParams()["m"] != "65536" {
		t.Errorf("current_params[m] = %q, want 65536", res.GetCurrentParams()["m"])
	}
}

func TestNeedsRehash_FalseWhenAtOrAboveTarget(t *testing.T) {
	ax := newTestContext(t)
	res, err := nodes.NeedsRehash(context.Background(), ax, &gen.NeedsRehashInput{
		PhcHash:      argon2idOraclePhc,
		TargetParams: map[string]string{"m": "65536", "t": "3", "p": "4"}, // exactly current
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.GetNeedsRehash() {
		t.Errorf("expected needs_rehash=false when current params meet target exactly, got %+v", res)
	}
}

func TestNeedsRehash_SkipsMissingAndNonNumericKeys(t *testing.T) {
	ax := newTestContext(t)
	hashed, err := nodes.HashPbkdf2(context.Background(), ax, &gen.HashPbkdf2Input{
		Password: "pw", Salt: "MTIzNDU2Nzg5MGFiY2RlZg==", SaltEncoding: "base64", Iterations: 600000, HashAlgorithm: "sha256", KeyLen: 32,
	})
	if err != nil || hashed.GetError() != "" {
		t.Fatalf("setup: %v %s", err, hashed.GetError())
	}
	// "hash" is a non-numeric param (algorithm name) and "nonexistent" is
	// absent from the hash's own params — neither should cause an error or
	// force needs_rehash.
	res, err := nodes.NeedsRehash(context.Background(), ax, &gen.NeedsRehashInput{
		PhcHash:      hashed.GetPhcHash(),
		TargetParams: map[string]string{"hash": "sha512", "nonexistent": "999", "i": "600000"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.GetError() != "" {
		t.Errorf("unexpected error: %s", res.GetError())
	}
	if res.GetNeedsRehash() {
		t.Errorf("expected needs_rehash=false (only numeric i=600000 matched, at target), got %+v", res)
	}
}

func TestNeedsRehash_UnknownFormat(t *testing.T) {
	ax := newTestContext(t)
	res, err := nodes.NeedsRehash(context.Background(), ax, &gen.NeedsRehashInput{PhcHash: "garbage", TargetParams: map[string]string{"m": "1"}})
	if err != nil {
		t.Fatal(err)
	}
	if res.GetError() != "UNKNOWN_HASH_FORMAT" {
		t.Errorf("error = %q, want UNKNOWN_HASH_FORMAT", res.GetError())
	}
}
