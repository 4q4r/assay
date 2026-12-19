package rotate

import "assay/internal/pool"

// Snapshot is one immutable generation of the ordered rotation pool. The
// pointer is published atomically; the slice is never mutated after publish.
type Snapshot struct {
	Generation uint64
	Candidates []pool.Candidate
}

// intersectByTag applies the R20 live-set semantics: nil means "no live-set
// intersection" (daemon start before the core is queried); any non-nil slice,
// including an empty one, is an exact tag intersection.
func intersectByTag(candidates []pool.Candidate, liveTags []string) []pool.Candidate {
	if liveTags == nil {
		return candidates
	}
	live := make(map[string]struct{}, len(liveTags))
	for _, tag := range liveTags {
		live[tag] = struct{}{}
	}
	filtered := make([]pool.Candidate, 0, len(candidates))
	for _, candidate := range candidates {
		if _, ok := live[candidate.Tag]; ok {
			filtered = append(filtered, candidate)
		}
	}
	return filtered
}

// sameCandidateTags reports whether two candidate lists have the same tag
// sequence. A match means reconcile can keep the current ring order/state.
func sameCandidateTags(left, right []pool.Candidate) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index].Tag != right[index].Tag {
			return false
		}
	}
	return true
}
