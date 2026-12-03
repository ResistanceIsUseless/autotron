package toolspec

import "testing"

// TestNoUnpinnedVersions is the guard that prevents sliding back to `@latest`.
// Every Go/pip tool MUST carry an explicit Version pin. System packages are
// exempt (their version comes from the base image / distro).
func TestNoUnpinnedVersions(t *testing.T) {
	for name, spec := range Registry {
		in := spec.Install
		isGoOrPip := in.GoPackage != "" || in.PipPackage != ""
		if isGoOrPip && in.Version == "" {
			t.Errorf("tool %q: Go/pip tool has no pinned Version (would resolve @latest)", name)
		}
		// Exactly one install source must be set.
		set := 0
		if in.GoPackage != "" {
			set++
		}
		if in.PipPackage != "" {
			set++
		}
		if in.SystemPkg != "" {
			set++
		}
		if set != 1 {
			t.Errorf("tool %q: expected exactly one install source, got %d", name, set)
		}
	}
}

// TestSpecConsistency checks each entry is internally coherent.
func TestSpecConsistency(t *testing.T) {
	for name, spec := range Registry {
		if spec.Name != name {
			t.Errorf("tool %q: Name field %q disagrees with map key", name, spec.Name)
		}
		if spec.Binary == "" {
			t.Errorf("tool %q: empty Binary", name)
		}
		if spec.BuildArgs == nil {
			t.Errorf("tool %q: nil BuildArgs", name)
		}
		// DependsOn must reference real specs.
		for _, dep := range spec.DependsOn {
			if _, ok := Registry[dep]; !ok {
				t.Errorf("tool %q: DependsOn %q is not a registered spec", name, dep)
			}
		}
	}
}

func TestExtrasAreInstallable(t *testing.T) {
	for _, extra := range Extras {
		if extra.Name == "" {
			t.Error("extra has empty Name")
		}
		hasGit := extra.GitURL != ""
		hasPackage := extra.SystemPkg != ""
		if hasGit == hasPackage {
			t.Errorf("extra %q: expected exactly one install source", extra.Name)
		}
		if hasGit && (extra.DestinationEnv == "" || extra.DefaultPath == "") {
			t.Errorf("extra %q: git source requires destination configuration", extra.Name)
		}
	}
}

// TestBuildArgsSmoke runs each BuildArgs with a trivial target+params to catch
// nil-map panics and required-param paths. Tools with required params are
// expected to error cleanly, not panic.
func TestBuildArgsSmoke(t *testing.T) {
	for name, spec := range Registry {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("tool %q: BuildArgs panicked: %v", name, r)
				}
			}()
			_, _ = spec.BuildArgs("example.com", map[string]any{})
		}()
	}
}
