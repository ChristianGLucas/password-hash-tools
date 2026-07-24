package nodes

import (
	"context"
	"strconv"
	"strings"

	"christiangeorgelucas/password-hash-tools/axiom"
	gen "christiangeorgelucas/password-hash-tools/gen"
)

// ParsePhcString inspects a stored hash string — as produced by any of this
// package's four Hash* nodes — and reports its algorithm, cost/tuning
// parameters, and salt, without verifying anything against it.
func ParsePhcString(ctx context.Context, ax axiom.Context, input *gen.ParsePhcStringInput) (*gen.PhcInfo, error) {
	phc := input.GetPhcHash()
	if phc == "" {
		return &gen.PhcInfo{Algorithm: "unknown", Error: "EMPTY_INPUT"}, nil
	}

	switch detectAlgorithmFamily(phc) {
	case "argon2id":
		p, ok := parseArgon2idPHC(phc)
		if !ok {
			return &gen.PhcInfo{Algorithm: "unknown", Error: "UNKNOWN_HASH_FORMAT"}, nil
		}
		return &gen.PhcInfo{
			Algorithm: "argon2id",
			Params: map[string]string{
				"v": strconv.Itoa(int(p.version)),
				"m": strconv.Itoa(int(p.memKiB)),
				"t": strconv.Itoa(int(p.iterations)),
				"p": strconv.Itoa(int(p.parallelism)),
			},
			SaltBase64: b64std(p.salt),
		}, nil

	case "bcrypt":
		parts := strings.Split(phc, "$")
		// ["", "2a"/"2b"/"2y", cost, saltandhash]
		if len(parts) != 4 {
			return &gen.PhcInfo{Algorithm: "unknown", Error: "UNKNOWN_HASH_FORMAT"}, nil
		}
		if _, err := strconv.Atoi(parts[2]); err != nil {
			return &gen.PhcInfo{Algorithm: "unknown", Error: "UNKNOWN_HASH_FORMAT"}, nil
		}
		return &gen.PhcInfo{
			Algorithm: "bcrypt",
			Params:    map[string]string{"cost": parts[2]},
		}, nil

	case "scrypt":
		p, ok := parseScryptPHC(phc)
		if !ok {
			return &gen.PhcInfo{Algorithm: "unknown", Error: "UNKNOWN_HASH_FORMAT"}, nil
		}
		return &gen.PhcInfo{
			Algorithm: "scrypt",
			Params: map[string]string{
				"n": strconv.Itoa(int(p.n)),
				"r": strconv.Itoa(int(p.r)),
				"p": strconv.Itoa(int(p.p)),
			},
			SaltBase64: b64std(p.salt),
		}, nil

	case "pbkdf2":
		p, ok := parsePbkdf2PHC(phc)
		if !ok {
			return &gen.PhcInfo{Algorithm: "unknown", Error: "UNKNOWN_HASH_FORMAT"}, nil
		}
		return &gen.PhcInfo{
			Algorithm: "pbkdf2-" + p.hashName,
			Params: map[string]string{
				"i":    strconv.Itoa(int(p.iterations)),
				"hash": p.hashName,
			},
			SaltBase64: b64std(p.salt),
		}, nil

	default:
		return &gen.PhcInfo{Algorithm: "unknown", Error: "UNKNOWN_HASH_FORMAT"}, nil
	}
}
