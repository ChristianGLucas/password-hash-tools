// Shared, non-node helpers for christiangeorgelucas/password-hash-tools: byte
// decoding, and encode/parse for the PHC-style storable hash strings each
// Hash* node produces. Not a node itself — axiom only treats files listed
// under `nodes:` in axiom.yaml as node entry points.
package nodes

import (
	"encoding/base64"
	"encoding/hex"
	"strconv"
	"strings"
)

// decodeBytes decodes data per encoding: "utf8" (default when empty), "hex",
// "base64" (standard alphabet, padded or unpadded), or "base64url". Returns
// a stable error token ("BAD_ENCODING") on failure, empty string on success.
func decodeBytes(data, encoding string) ([]byte, string) {
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "", "utf8":
		return []byte(data), ""
	case "hex":
		b, err := hex.DecodeString(data)
		if err != nil {
			return nil, "BAD_ENCODING"
		}
		return b, ""
	case "base64":
		if b, err := base64.StdEncoding.DecodeString(data); err == nil {
			return b, ""
		}
		if b, err := base64.RawStdEncoding.DecodeString(data); err == nil {
			return b, ""
		}
		return nil, "BAD_ENCODING"
	case "base64url":
		if b, err := base64.URLEncoding.DecodeString(data); err == nil {
			return b, ""
		}
		if b, err := base64.RawURLEncoding.DecodeString(data); err == nil {
			return b, ""
		}
		return nil, "BAD_ENCODING"
	default:
		return nil, "BAD_ENCODING"
	}
}

// decodeSalt decodes a salt field, defaulting to "base64" (not "utf8") when
// salt_encoding is empty — a KDF salt is almost always random bytes handed
// around as base64, unlike a text payload.
func decodeSalt(data, encoding string) ([]byte, string) {
	enc := strings.ToLower(strings.TrimSpace(encoding))
	if enc == "" {
		enc = "base64"
	}
	return decodeBytes(data, enc)
}

func b64std(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// b64raw / b64rawDecode: unpadded standard-alphabet base64, the encoding PHC
// strings use for their salt/hash segments.
func b64raw(b []byte) string { return base64.RawStdEncoding.EncodeToString(b) }

func b64rawDecode(s string) ([]byte, bool) {
	b, err := base64.RawStdEncoding.DecodeString(s)
	if err != nil {
		return nil, false
	}
	return b, true
}

// detectAlgorithmFamily identifies the algorithm family from a stored hash
// string's prefix, without validating the rest of it. Returns "" if no
// recognized prefix matches.
func detectAlgorithmFamily(s string) string {
	switch {
	case strings.HasPrefix(s, "$argon2id$"):
		return "argon2id"
	case strings.HasPrefix(s, "$2a$"), strings.HasPrefix(s, "$2b$"), strings.HasPrefix(s, "$2y$"):
		return "bcrypt"
	case strings.HasPrefix(s, "$scrypt$"):
		return "scrypt"
	case strings.HasPrefix(s, "$pbkdf2-"):
		return "pbkdf2"
	default:
		return ""
	}
}

// ── Argon2id PHC string ($argon2id$v=19$m=..,t=..,p=..$salt$hash) ─────────

type argon2idParams struct {
	version, memKiB, iterations, parallelism uint32
	salt, hash                               []byte
}

func encodeArgon2idPHC(memKiB, iterations, parallelism uint32, salt, hash []byte) string {
	return "$argon2id$v=19$m=" + strconv.Itoa(int(memKiB)) +
		",t=" + strconv.Itoa(int(iterations)) +
		",p=" + strconv.Itoa(int(parallelism)) +
		"$" + b64raw(salt) + "$" + b64raw(hash)
}

func parseArgon2idPHC(s string) (*argon2idParams, bool) {
	parts := strings.Split(s, "$")
	// ["", "argon2id", "v=19", "m=..,t=..,p=..", salt, hash]
	if len(parts) != 6 || parts[1] != "argon2id" {
		return nil, false
	}
	if !strings.HasPrefix(parts[2], "v=") {
		return nil, false
	}
	v, err := strconv.ParseUint(strings.TrimPrefix(parts[2], "v="), 10, 32)
	if err != nil {
		return nil, false
	}
	kv := map[string]uint64{}
	for _, pair := range strings.Split(parts[3], ",") {
		k, val, ok := strings.Cut(pair, "=")
		if !ok {
			return nil, false
		}
		n, err := strconv.ParseUint(val, 10, 32)
		if err != nil {
			return nil, false
		}
		kv[k] = n
	}
	m, ok1 := kv["m"]
	t, ok2 := kv["t"]
	p, ok3 := kv["p"]
	if !ok1 || !ok2 || !ok3 || p > 255 {
		return nil, false
	}
	salt, ok := b64rawDecode(parts[4])
	if !ok {
		return nil, false
	}
	hash, ok := b64rawDecode(parts[5])
	if !ok {
		return nil, false
	}
	return &argon2idParams{
		version: uint32(v), memKiB: uint32(m), iterations: uint32(t), parallelism: uint32(p),
		salt: salt, hash: hash,
	}, true
}

// ── scrypt PHC-style string ($scrypt$n=..,r=..,p=..$salt$hash) ────────────
// This is this package's own documented encoding — not claimed to match any
// third-party library's scrypt string format.

type scryptParams struct {
	n, r, p    uint32
	salt, hash []byte
}

func encodeScryptPHC(n, r, p uint32, salt, hash []byte) string {
	return "$scrypt$n=" + strconv.Itoa(int(n)) +
		",r=" + strconv.Itoa(int(r)) +
		",p=" + strconv.Itoa(int(p)) +
		"$" + b64raw(salt) + "$" + b64raw(hash)
}

func parseScryptPHC(s string) (*scryptParams, bool) {
	parts := strings.Split(s, "$")
	// ["", "scrypt", "n=..,r=..,p=..", salt, hash]
	if len(parts) != 5 || parts[1] != "scrypt" {
		return nil, false
	}
	kv := map[string]uint64{}
	for _, pair := range strings.Split(parts[2], ",") {
		k, val, ok := strings.Cut(pair, "=")
		if !ok {
			return nil, false
		}
		n, err := strconv.ParseUint(val, 10, 32)
		if err != nil {
			return nil, false
		}
		kv[k] = n
	}
	n, ok1 := kv["n"]
	r, ok2 := kv["r"]
	p, ok3 := kv["p"]
	if !ok1 || !ok2 || !ok3 {
		return nil, false
	}
	salt, ok := b64rawDecode(parts[3])
	if !ok {
		return nil, false
	}
	hash, ok := b64rawDecode(parts[4])
	if !ok {
		return nil, false
	}
	return &scryptParams{n: uint32(n), r: uint32(r), p: uint32(p), salt: salt, hash: hash}, true
}

// ── PBKDF2 PHC-style string ($pbkdf2-<hash>$i=..$salt$hash) ───────────────
// Also this package's own documented encoding.

type pbkdf2Params struct {
	hashName   string
	iterations uint32
	salt, hash []byte
}

func encodePbkdf2PHC(hashName string, iterations uint32, salt, hash []byte) string {
	return "$pbkdf2-" + hashName + "$i=" + strconv.Itoa(int(iterations)) +
		"$" + b64raw(salt) + "$" + b64raw(hash)
}

func parsePbkdf2PHC(s string) (*pbkdf2Params, bool) {
	parts := strings.Split(s, "$")
	// ["", "pbkdf2-<hash>", "i=..", salt, hash]
	if len(parts) != 5 || !strings.HasPrefix(parts[1], "pbkdf2-") {
		return nil, false
	}
	hashName := strings.TrimPrefix(parts[1], "pbkdf2-")
	if !strings.HasPrefix(parts[2], "i=") {
		return nil, false
	}
	iter, err := strconv.ParseUint(strings.TrimPrefix(parts[2], "i="), 10, 32)
	if err != nil {
		return nil, false
	}
	salt, ok := b64rawDecode(parts[3])
	if !ok {
		return nil, false
	}
	hash, ok := b64rawDecode(parts[4])
	if !ok {
		return nil, false
	}
	return &pbkdf2Params{hashName: hashName, iterations: uint32(iter), salt: salt, hash: hash}, true
}
