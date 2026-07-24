package nodes_test

import (
	"context"
	"testing"

	gen "christiangeorgelucas/password-hash-tools/gen"
	"christiangeorgelucas/password-hash-tools/nodes"
)

// Independent-oracle vectors: RFC 6070 PBKDF2-HMAC-SHA1 test vectors 1 and
// 2 (P="password", S="salt") — published spec vectors, cross-checked
// against Python's hashlib.pbkdf2_hmac (OpenSSL) before being pasted here.
const (
	pbkdf2OraclePassword    = "password"
	pbkdf2OracleSaltB64     = "c2FsdA==" // base64("salt")
	pbkdf2OracleHex1Iter    = "0c60c80f961f0e71f3a9b524af6012062fe037a6"
	pbkdf2OracleHex4096Iter = "4b007901b765489abead49d926f721d065a429c1"
)

func TestHashPbkdf2_OracleVectors(t *testing.T) {
	ax := newTestContext(t)

	got1, err := nodes.HashPbkdf2(context.Background(), ax, &gen.HashPbkdf2Input{
		Password: pbkdf2OraclePassword, Salt: pbkdf2OracleSaltB64, SaltEncoding: "base64",
		Iterations: 1, HashAlgorithm: "sha1", KeyLen: 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got1.GetHashHex() != pbkdf2OracleHex1Iter {
		t.Errorf("1-iter hash_hex mismatch:\n got  = %s\n want = %s (RFC 6070 vector 1)", got1.GetHashHex(), pbkdf2OracleHex1Iter)
	}

	got2, err := nodes.HashPbkdf2(context.Background(), ax, &gen.HashPbkdf2Input{
		Password: pbkdf2OraclePassword, Salt: pbkdf2OracleSaltB64, SaltEncoding: "base64",
		Iterations: 4096, HashAlgorithm: "sha1", KeyLen: 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got2.GetHashHex() != pbkdf2OracleHex4096Iter {
		t.Errorf("4096-iter hash_hex mismatch:\n got  = %s\n want = %s (RFC 6070 vector 2)", got2.GetHashHex(), pbkdf2OracleHex4096Iter)
	}
}

func TestHashPbkdf2_Deterministic(t *testing.T) {
	ax := newTestContext(t)
	input := &gen.HashPbkdf2Input{Password: "pw", Salt: "MTIzNDU2Nzg5MGFiY2RlZg==", SaltEncoding: "base64", Iterations: 10, KeyLen: 16}
	got1, err := nodes.HashPbkdf2(context.Background(), ax, input)
	if err != nil {
		t.Fatal(err)
	}
	got2, err := nodes.HashPbkdf2(context.Background(), ax, input)
	if err != nil {
		t.Fatal(err)
	}
	if got1.GetPhcHash() != got2.GetPhcHash() || got1.GetPhcHash() == "" {
		t.Errorf("expected identical, non-empty hashes for identical input; got %q and %q", got1.GetPhcHash(), got2.GetPhcHash())
	}
}

func TestHashPbkdf2_Defaults(t *testing.T) {
	ax := newTestContext(t)
	got, err := nodes.HashPbkdf2(context.Background(), ax, &gen.HashPbkdf2Input{Password: "pw", Salt: "MTIzNDU2Nzg5MGFiY2RlZg==", SaltEncoding: "base64"})
	if err != nil {
		t.Fatal(err)
	}
	if got.GetAlgorithm() != "pbkdf2-sha256" {
		t.Errorf("algorithm = %q, want pbkdf2-sha256 (default hash)", got.GetAlgorithm())
	}
	want := "$pbkdf2-sha256$i=600000$"
	if len(got.GetPhcHash()) < len(want) || got.GetPhcHash()[:len(want)] != want {
		t.Errorf("expected default 600000 iterations baked into phc_hash, got %q", got.GetPhcHash())
	}
	if len(got.GetHashHex()) != 64 { // 32-byte default key_len
		t.Errorf("expected 32-byte default key, got %d hex chars", len(got.GetHashHex()))
	}
}

func TestHashPbkdf2_ErrorPaths(t *testing.T) {
	ax := newTestContext(t)
	cases := []struct {
		name  string
		input *gen.HashPbkdf2Input
		want  string
	}{
		{"empty salt", &gen.HashPbkdf2Input{Password: "pw"}, "EMPTY_SALT"},
		{"unknown hash algorithm", &gen.HashPbkdf2Input{Password: "pw", Salt: "MTIzNDU2Nzg5MGFiY2RlZg==", SaltEncoding: "base64", HashAlgorithm: "md5"}, "UNKNOWN_HASH_ALGORITHM"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := nodes.HashPbkdf2(context.Background(), ax, tc.input)
			if err != nil {
				t.Fatalf("unexpected Go error: %v", err)
			}
			if got.GetError() != tc.want {
				t.Errorf("error = %q, want %q", got.GetError(), tc.want)
			}
		})
	}
}
