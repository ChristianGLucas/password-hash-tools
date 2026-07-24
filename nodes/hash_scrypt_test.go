package nodes_test

import (
	"context"
	"testing"

	gen "christiangeorgelucas/password-hash-tools/gen"
	"christiangeorgelucas/password-hash-tools/nodes"
)

// Independent-oracle vector: RFC 7914 §12 test vector 2 (P="password",
// S="NaCl", N=1024, r=8, p=16, dkLen=64) — a published spec vector,
// cross-checked against Python's hashlib.scrypt (OpenSSL) before being
// pasted here.
const (
	scryptOraclePassword = "password"
	scryptOracleSaltB64  = "TmFDbA==" // base64("NaCl")
	scryptOracleHex      = "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b3731622eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640"
)

func TestHashScrypt_OracleVector(t *testing.T) {
	ax := newTestContext(t)
	got, err := nodes.HashScrypt(context.Background(), ax, &gen.HashScryptInput{
		Password: scryptOraclePassword, Salt: scryptOracleSaltB64, SaltEncoding: "base64",
		N: 1024, R: 8, P: 16, KeyLen: 64,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.GetError() != "" {
		t.Fatalf("unexpected error: %s", got.GetError())
	}
	if got.GetHashHex() != scryptOracleHex {
		t.Errorf("hash_hex mismatch:\n got  = %s\n want = %s (RFC 7914 vector 2)", got.GetHashHex(), scryptOracleHex)
	}
}

func TestHashScrypt_Deterministic(t *testing.T) {
	ax := newTestContext(t)
	input := &gen.HashScryptInput{Password: "pw", Salt: "MTIzNDU2Nzg5MGFiY2RlZg==", SaltEncoding: "base64", N: 16, R: 1, P: 1, KeyLen: 16}
	got1, err := nodes.HashScrypt(context.Background(), ax, input)
	if err != nil {
		t.Fatal(err)
	}
	got2, err := nodes.HashScrypt(context.Background(), ax, input)
	if err != nil {
		t.Fatal(err)
	}
	if got1.GetPhcHash() != got2.GetPhcHash() || got1.GetPhcHash() == "" {
		t.Errorf("expected identical, non-empty hashes for identical input; got %q and %q", got1.GetPhcHash(), got2.GetPhcHash())
	}
}

func TestHashScrypt_Defaults(t *testing.T) {
	ax := newTestContext(t)
	got, err := nodes.HashScrypt(context.Background(), ax, &gen.HashScryptInput{Password: "pw", Salt: "MTIzNDU2Nzg5MGFiY2RlZg==", SaltEncoding: "base64"})
	if err != nil {
		t.Fatal(err)
	}
	want := "$scrypt$n=16384,r=8,p=1$"
	if len(got.GetPhcHash()) < len(want) || got.GetPhcHash()[:len(want)] != want {
		t.Errorf("expected defaults n=16384,r=8,p=1 baked into phc_hash, got %q", got.GetPhcHash())
	}
	if len(got.GetHashHex()) != 64 { // 32-byte default key_len
		t.Errorf("expected 32-byte default key, got %d hex chars", len(got.GetHashHex()))
	}
}

func TestHashScrypt_ErrorPaths(t *testing.T) {
	ax := newTestContext(t)
	cases := []struct {
		name  string
		input *gen.HashScryptInput
		want  string
	}{
		{"empty salt", &gen.HashScryptInput{Password: "pw"}, "EMPTY_SALT"},
		{"N not power of 2", &gen.HashScryptInput{Password: "pw", Salt: "MTIzNDU2Nzg5MGFiY2RlZg==", SaltEncoding: "base64", N: 100, R: 8, P: 1}, "INVALID_PARAMS"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := nodes.HashScrypt(context.Background(), ax, tc.input)
			if err != nil {
				t.Fatalf("unexpected Go error: %v", err)
			}
			if got.GetError() != tc.want {
				t.Errorf("error = %q, want %q", got.GetError(), tc.want)
			}
		})
	}
}
