package nodes_test

import (
	"context"
	"testing"

	gen "christiangeorgelucas/password-hash-tools/gen"
	"christiangeorgelucas/password-hash-tools/nodes"
)

// Verify dispatches to the matching per-algorithm verifier by auto-
// detecting the hash's prefix; these tests exercise the dispatch itself
// (each per-algorithm verifier already has its own oracle tests).
func TestVerify_DispatchesToEachAlgorithm(t *testing.T) {
	ax := newTestContext(t)

	argon2Hash, err := nodes.HashArgon2id(context.Background(), ax, &gen.HashArgon2IdInput{
		Password: "pw1", Salt: "MTIzNDU2Nzg5MGFiY2RlZg==", SaltEncoding: "base64", MemoryKib: 1024, Iterations: 1, Parallelism: 1, KeyLen: 16,
	})
	if err != nil || argon2Hash.GetError() != "" {
		t.Fatalf("setup: %v %s", err, argon2Hash.GetError())
	}
	bcryptHash, err := nodes.HashBcrypt(context.Background(), ax, &gen.HashBcryptInput{Password: "pw2", Cost: 4})
	if err != nil || bcryptHash.GetError() != "" {
		t.Fatalf("setup: %v %s", err, bcryptHash.GetError())
	}
	scryptHash, err := nodes.HashScrypt(context.Background(), ax, &gen.HashScryptInput{
		Password: "pw3", Salt: "MTIzNDU2Nzg5MGFiY2RlZg==", SaltEncoding: "base64", N: 16, R: 1, P: 1, KeyLen: 16,
	})
	if err != nil || scryptHash.GetError() != "" {
		t.Fatalf("setup: %v %s", err, scryptHash.GetError())
	}
	pbkdf2Hash, err := nodes.HashPbkdf2(context.Background(), ax, &gen.HashPbkdf2Input{
		Password: "pw4", Salt: "MTIzNDU2Nzg5MGFiY2RlZg==", SaltEncoding: "base64", Iterations: 10, KeyLen: 16,
	})
	if err != nil || pbkdf2Hash.GetError() != "" {
		t.Fatalf("setup: %v %s", err, pbkdf2Hash.GetError())
	}

	cases := []struct {
		name, password, hash, wantAlgorithm string
	}{
		{"argon2id", "pw1", argon2Hash.GetPhcHash(), "argon2id"},
		{"bcrypt", "pw2", bcryptHash.GetPhcHash(), "bcrypt"},
		{"scrypt", "pw3", scryptHash.GetPhcHash(), "scrypt"},
		{"pbkdf2", "pw4", pbkdf2Hash.GetPhcHash(), "pbkdf2-sha256"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := nodes.Verify(context.Background(), ax, &gen.VerifyInput{Password: tc.password, PhcHash: tc.hash})
			if err != nil {
				t.Fatal(err)
			}
			if !res.GetMatches() {
				t.Errorf("expected match for correct %s password, got %+v", tc.name, res)
			}
			if res.GetAlgorithm() != tc.wantAlgorithm {
				t.Errorf("algorithm = %q, want %q", res.GetAlgorithm(), tc.wantAlgorithm)
			}

			wrongRes, err := nodes.Verify(context.Background(), ax, &gen.VerifyInput{Password: "wrong", PhcHash: tc.hash})
			if err != nil {
				t.Fatal(err)
			}
			if wrongRes.GetMatches() {
				t.Errorf("expected non-match for wrong %s password", tc.name)
			}
		})
	}
}

func TestVerify_UnknownFormat(t *testing.T) {
	ax := newTestContext(t)
	res, err := nodes.Verify(context.Background(), ax, &gen.VerifyInput{Password: "pw", PhcHash: "not-a-recognized-hash"})
	if err != nil {
		t.Fatal(err)
	}
	if res.GetError() != "UNKNOWN_HASH_FORMAT" {
		t.Errorf("error = %q, want UNKNOWN_HASH_FORMAT", res.GetError())
	}
}

func TestVerify_EmptyInput(t *testing.T) {
	ax := newTestContext(t)
	res, err := nodes.Verify(context.Background(), ax, &gen.VerifyInput{Password: "pw", PhcHash: ""})
	if err != nil {
		t.Fatal(err)
	}
	if res.GetError() != "EMPTY_INPUT" {
		t.Errorf("error = %q, want EMPTY_INPUT", res.GetError())
	}
}
