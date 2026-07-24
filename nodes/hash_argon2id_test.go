package nodes_test

import (
	"context"
	"testing"

	gen "christiangeorgelucas/password-hash-tools/gen"
	"christiangeorgelucas/password-hash-tools/nodes"
)

// Independent-oracle vector: produced by Python's argon2-cffi (bindings to
// the Argon2 reference C implementation), NOT by this package's Go code.
// Regenerated and self-verified with argon2-cffi's own verify_secret before
// being pasted here (see the retrospective for the generation script).
const (
	argon2idOraclePassword = "correct horse battery staple"
	argon2idOracleSaltB64  = "YXhpb21wd2hhc2hzYWx0MQ==" // base64("axiompwhashsalt1")
	argon2idOracleHex      = "3f0380f636a5a81b9481bea608427c88bce01bab80929ec170719b15678002fd"
	argon2idOraclePhc      = "$argon2id$v=19$m=65536,t=3,p=4$YXhpb21wd2hhc2hzYWx0MQ$PwOA9jalqBuUgb6mCEJ8iLzgG6uAkp7BcHGbFWeAAv0"
)

func TestHashArgon2id_OracleVector(t *testing.T) {
	ax := newTestContext(t)
	got, err := nodes.HashArgon2id(context.Background(), ax, &gen.HashArgon2IdInput{
		Password:     argon2idOraclePassword,
		Salt:         argon2idOracleSaltB64,
		SaltEncoding: "base64",
		MemoryKib:    65536,
		Iterations:   3,
		Parallelism:  4,
		KeyLen:       32,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.GetError() != "" {
		t.Fatalf("unexpected node error: %s", got.GetError())
	}
	if got.GetHashHex() != argon2idOracleHex {
		t.Errorf("hash_hex mismatch:\n got  = %s\n want = %s (from argon2-cffi)", got.GetHashHex(), argon2idOracleHex)
	}
	if got.GetPhcHash() != argon2idOraclePhc {
		t.Errorf("phc_hash mismatch:\n got  = %s\n want = %s (from argon2-cffi)", got.GetPhcHash(), argon2idOraclePhc)
	}
	if got.GetAlgorithm() != "argon2id" {
		t.Errorf("algorithm = %q, want argon2id", got.GetAlgorithm())
	}
}

func TestHashArgon2id_Deterministic(t *testing.T) {
	ax := newTestContext(t)
	input := &gen.HashArgon2IdInput{
		Password: "same password", Salt: "MTIzNDU2Nzg5MGFiY2RlZg==", SaltEncoding: "base64",
		MemoryKib: 1024, Iterations: 1, Parallelism: 1, KeyLen: 16,
	}
	got1, err := nodes.HashArgon2id(context.Background(), ax, input)
	if err != nil {
		t.Fatal(err)
	}
	got2, err := nodes.HashArgon2id(context.Background(), ax, input)
	if err != nil {
		t.Fatal(err)
	}
	if got1.GetPhcHash() != got2.GetPhcHash() || got1.GetPhcHash() == "" {
		t.Errorf("expected identical, non-empty hashes for identical input; got %q and %q", got1.GetPhcHash(), got2.GetPhcHash())
	}
}

func TestHashArgon2id_Defaults(t *testing.T) {
	ax := newTestContext(t)
	got, err := nodes.HashArgon2id(context.Background(), ax, &gen.HashArgon2IdInput{
		Password: "pw", Salt: "MTIzNDU2Nzg5MGFiY2RlZg==", SaltEncoding: "base64",
		// memory/iterations/parallelism/key_len all left 0
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.GetError() != "" {
		t.Fatalf("unexpected error: %s", got.GetError())
	}
	want := "$argon2id$v=19$m=65536,t=3,p=4$"
	if len(got.GetPhcHash()) < len(want) || got.GetPhcHash()[:len(want)] != want {
		t.Errorf("expected defaults m=65536,t=3,p=4 baked into phc_hash, got %q", got.GetPhcHash())
	}
	if got.GetHashHex() == "" || len(got.GetHashHex()) != 64 { // 32-byte default key_len
		t.Errorf("expected 32-byte (64 hex char) default key, got %d hex chars", len(got.GetHashHex()))
	}
}

func TestHashArgon2id_ErrorPaths(t *testing.T) {
	ax := newTestContext(t)
	cases := []struct {
		name  string
		input *gen.HashArgon2IdInput
		want  string
	}{
		{"empty salt", &gen.HashArgon2IdInput{Password: "pw"}, "EMPTY_SALT"},
		{"too-short salt", &gen.HashArgon2IdInput{Password: "pw", Salt: "AQIDBA==", SaltEncoding: "base64"}, "SALT_TOO_SHORT"}, // 4 bytes
		{"bad salt encoding", &gen.HashArgon2IdInput{Password: "pw", Salt: "not valid hex!!", SaltEncoding: "hex"}, "BAD_ENCODING"},
		{"parallelism too large", &gen.HashArgon2IdInput{Password: "pw", Salt: "MTIzNDU2Nzg5MGFiY2RlZg==", SaltEncoding: "base64", Parallelism: 999}, "INVALID_PARAMS"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := nodes.HashArgon2id(context.Background(), ax, tc.input)
			if err != nil {
				t.Fatalf("unexpected Go error: %v", err)
			}
			if got.GetError() != tc.want {
				t.Errorf("error = %q, want %q", got.GetError(), tc.want)
			}
			if got.GetPhcHash() != "" {
				t.Errorf("expected empty phc_hash on error, got %q", got.GetPhcHash())
			}
		})
	}
}
