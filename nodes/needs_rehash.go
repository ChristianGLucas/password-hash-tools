package nodes

import (
	"context"
	"strconv"

	"christiangeorgelucas/password-hash-tools/axiom"
	gen "christiangeorgelucas/password-hash-tools/gen"
)

// NeedsRehash decides whether a stored hash's embedded cost parameters have
// fallen below a caller-chosen current target (e.g. after raising the
// site-wide Argon2id memory cost), so it should be re-hashed the next time
// the plaintext password is available (typically right after a successful
// login). It reuses ParsePhcString to identify the algorithm and parse the
// hash's own parameters, then compares each parameter present in both sets
// numerically; a target key with no numeric counterpart (or absent from the
// hash's own params) is skipped, not an error.
func NeedsRehash(ctx context.Context, ax axiom.Context, input *gen.NeedsRehashInput) (*gen.NeedsRehashResult, error) {
	info, err := ParsePhcString(ctx, ax, &gen.ParsePhcStringInput{PhcHash: input.GetPhcHash()})
	if err != nil {
		return nil, err
	}
	if info.GetError() != "" {
		return &gen.NeedsRehashResult{Algorithm: "unknown", Error: info.GetError()}, nil
	}

	needs := false
	for key, targetStr := range input.GetTargetParams() {
		curStr, ok := info.GetParams()[key]
		if !ok {
			continue
		}
		targetN, err1 := strconv.ParseFloat(targetStr, 64)
		curN, err2 := strconv.ParseFloat(curStr, 64)
		if err1 != nil || err2 != nil {
			continue // non-numeric params (e.g. pbkdf2's "hash" name) are skipped
		}
		if curN < targetN {
			needs = true
		}
	}

	return &gen.NeedsRehashResult{
		NeedsRehash:   needs,
		Algorithm:     info.GetAlgorithm(),
		CurrentParams: info.GetParams(),
	}, nil
}
