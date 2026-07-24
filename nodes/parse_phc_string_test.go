package nodes_test

import (
	"context"
	"testing"

	gen "christiangeorgelucas/password-hash-tools/gen"
	"christiangeorgelucas/password-hash-tools/nodes"
)

func TestParsePhcString_Argon2id(t *testing.T) {
	ax := newTestContext(t)
	got, err := nodes.ParsePhcString(context.Background(), ax, &gen.ParsePhcStringInput{PhcHash: argon2idOraclePhc})
	if err != nil {
		t.Fatal(err)
	}
	if got.GetAlgorithm() != "argon2id" {
		t.Fatalf("algorithm = %q, want argon2id", got.GetAlgorithm())
	}
	want := map[string]string{"v": "19", "m": "65536", "t": "3", "p": "4"}
	for k, v := range want {
		if got.GetParams()[k] != v {
			t.Errorf("params[%q] = %q, want %q", k, got.GetParams()[k], v)
		}
	}
	if got.GetSaltBase64() != argon2idOracleSaltB64 {
		t.Errorf("salt_base64 = %q, want %q", got.GetSaltBase64(), argon2idOracleSaltB64)
	}
}

func TestParsePhcString_Bcrypt(t *testing.T) {
	ax := newTestContext(t)
	got, err := nodes.ParsePhcString(context.Background(), ax, &gen.ParsePhcStringInput{PhcHash: bcryptOracleHash})
	if err != nil {
		t.Fatal(err)
	}
	if got.GetAlgorithm() != "bcrypt" {
		t.Fatalf("algorithm = %q, want bcrypt", got.GetAlgorithm())
	}
	if got.GetParams()["cost"] != "10" {
		t.Errorf("params[cost] = %q, want 10", got.GetParams()["cost"])
	}
	if got.GetSaltBase64() != "" {
		t.Errorf("expected empty salt_base64 for bcrypt, got %q", got.GetSaltBase64())
	}
}

func TestParsePhcString_ScryptAndPbkdf2(t *testing.T) {
	ax := newTestContext(t)

	scryptHash, err := nodes.HashScrypt(context.Background(), ax, &gen.HashScryptInput{
		Password: "pw", Salt: "MTIzNDU2Nzg5MGFiY2RlZg==", SaltEncoding: "base64", N: 16384, R: 8, P: 2, KeyLen: 32,
	})
	if err != nil || scryptHash.GetError() != "" {
		t.Fatalf("setup: %v %s", err, scryptHash.GetError())
	}
	info, err := nodes.ParsePhcString(context.Background(), ax, &gen.ParsePhcStringInput{PhcHash: scryptHash.GetPhcHash()})
	if err != nil {
		t.Fatal(err)
	}
	if info.GetAlgorithm() != "scrypt" || info.GetParams()["n"] != "16384" || info.GetParams()["r"] != "8" || info.GetParams()["p"] != "2" {
		t.Errorf("unexpected scrypt parse: %+v", info)
	}

	pbkdf2Hash, err := nodes.HashPbkdf2(context.Background(), ax, &gen.HashPbkdf2Input{
		Password: "pw", Salt: "MTIzNDU2Nzg5MGFiY2RlZg==", SaltEncoding: "base64", Iterations: 12345, HashAlgorithm: "sha512", KeyLen: 32,
	})
	if err != nil || pbkdf2Hash.GetError() != "" {
		t.Fatalf("setup: %v %s", err, pbkdf2Hash.GetError())
	}
	info2, err := nodes.ParsePhcString(context.Background(), ax, &gen.ParsePhcStringInput{PhcHash: pbkdf2Hash.GetPhcHash()})
	if err != nil {
		t.Fatal(err)
	}
	if info2.GetAlgorithm() != "pbkdf2-sha512" || info2.GetParams()["i"] != "12345" || info2.GetParams()["hash"] != "sha512" {
		t.Errorf("unexpected pbkdf2 parse: %+v", info2)
	}
}

func TestParsePhcString_ErrorPaths(t *testing.T) {
	ax := newTestContext(t)

	empty, err := nodes.ParsePhcString(context.Background(), ax, &gen.ParsePhcStringInput{PhcHash: ""})
	if err != nil {
		t.Fatal(err)
	}
	if empty.GetError() != "EMPTY_INPUT" || empty.GetAlgorithm() != "unknown" {
		t.Errorf("empty input: error=%q algorithm=%q, want EMPTY_INPUT/unknown", empty.GetError(), empty.GetAlgorithm())
	}

	garbage, err := nodes.ParsePhcString(context.Background(), ax, &gen.ParsePhcStringInput{PhcHash: "totally not a hash"})
	if err != nil {
		t.Fatal(err)
	}
	if garbage.GetError() != "UNKNOWN_HASH_FORMAT" || garbage.GetAlgorithm() != "unknown" {
		t.Errorf("garbage input: error=%q algorithm=%q, want UNKNOWN_HASH_FORMAT/unknown", garbage.GetError(), garbage.GetAlgorithm())
	}
}
