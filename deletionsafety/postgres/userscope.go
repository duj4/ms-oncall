package postgres

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	ds "github.com/target/goalert/deletionsafety"
)

// allowsForeignTargets limits per-target PA scope to existing-root deletion
// and the approved homogeneous CM/NR and legacy IntegrationKey profiles.
func allowsForeignTargets(targets []ds.Resource) bool {
	if len(targets) == 1 {
		return foreignRootKind(targets[0].Kind)
	}
	return len(targets) > 1 && perTargetScope(targets[0].Kind) &&
		targets[0].Kind != ds.ResourceUser && homogeneous(targets)
}

func foreignRootKind(kind ds.ResourceKind) bool {
	switch kind {
	case ds.ResourceService, ds.ResourceEscalationPolicy, ds.ResourceSchedule, ds.ResourceRotation:
		return true
	default:
		return perTargetScope(kind)
	}
}

func perTargetScope(kind ds.ResourceKind) bool {
	switch kind {
	case ds.ResourceUser, ds.ResourceContactMethod, ds.ResourceNotificationRule, ds.ResourceIntegrationKey:
		return true
	default:
		return false
	}
}

func homogeneous(targets []ds.Resource) bool {
	return !slices.ContainsFunc(targets, func(r ds.Resource) bool { return r.Kind != targets[0].Kind })
}

// BatchScopeFingerprint combines target-bound facts for supported homogeneous
// profiles. Other batches continue to require identical scope across targets.
func BatchScopeFingerprint(targets []ds.Resource, fingerprints []string) (string, error) {
	if len(targets) == 0 || len(targets) != len(fingerprints) {
		return "", unavailable()
	}
	for _, fp := range fingerprints {
		b, err := hex.DecodeString(fp)
		if err != nil || len(b) != sha256.Size || strings.ToLower(fp) != fp {
			return "", unavailable()
		}
	}
	// An Override contributes its own consent facts while its authorization
	// remains Schedule- and Home-scoped. Combining hashes grants no new scope.
	kind := targets[0].Kind
	if (kind != ds.ResourceUserOverride && !perTargetScope(kind)) || !homogeneous(targets) {
		for _, fp := range fingerprints {
			if fp != fingerprints[0] {
				return "", unavailable()
			}
		}
		return fingerprints[0], nil
	}
	values := slices.Clone(fingerprints)
	slices.Sort(values)
	values = slices.Compact(values)
	if len(values) == 1 {
		return values[0], nil
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(strings.Join(values, ":")))), nil
}
