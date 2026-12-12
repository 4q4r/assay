//go:build !nomimicry

package mimicry

import (
	"fmt"
	"slices"

	utls "github.com/refraction-networking/utls"
)

// profileNames is the exact accepted set (§15.11). There is no "random" and no
// default: an empty or unknown name is an error naming the key path.
var profileNames = []string{"chrome", "firefox", "safari", "edge"}

// ResolveProfile resolves an explicitly configured profile name.
func (s *replayShim) ResolveProfile(name string) (Profile, error) {
	if !s.opts.Enabled {
		return Profile{}, ErrUnsupported
	}
	return resolveProfile(name)
}

func resolveProfile(name string) (Profile, error) {
	if name == "" {
		return Profile{}, fmt.Errorf("mimicry: %s is empty; set one of %v", KeyProfile, profileNames)
	}
	var id utls.ClientHelloID
	family := FamilyUnknown
	switch name {
	case "chrome":
		id, family = utls.HelloChrome_Auto, FamilyChromium
	case "firefox":
		id, family = utls.HelloFirefox_Auto, FamilyFirefox
	case "safari":
		id, family = utls.HelloSafari_Auto, FamilySafari
	case "edge":
		// Edge is Chromium: same family shapes its h2 leg.
		id, family = utls.HelloEdge_Auto, FamilyChromium
	default:
		return Profile{}, fmt.Errorf("mimicry: %s=%q is not one of %v", KeyProfile, name, profileNames)
	}
	spec, err := utls.UTLSIdToSpec(id)
	if err != nil {
		return Profile{}, fmt.Errorf("mimicry: %s=%q: %w", KeyProfile, name, err)
	}
	return Profile{Name: name, Family: family, spec: &spec}, nil
}

// profileNamesSupported is a test seam for the exact accepted set.
func profileNamesSupported() []string {
	return slices.Clone(profileNames)
}
