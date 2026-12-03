package toolspec

import (
	"context"
	"fmt"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	StatusOK           = "ok"
	StatusMissing      = "missing"
	StatusWrongVersion = "wrong-version"
	StatusUnverifiable = "unverifiable"
)

// DoctorResult describes the installed state of one tool.
type DoctorResult struct {
	Name      string
	Binary    string
	Status    string
	Installed string
	Expected  string
	Detail    string
}

// CheckInstalled verifies a binary path against its declared version.
func CheckInstalled(ctx context.Context, spec ToolSpec, path string) DoctorResult {
	result := DoctorResult{
		Name:     spec.Name,
		Binary:   spec.Binary,
		Expected: spec.Install.Version,
	}
	if path == "" {
		result.Status = StatusMissing
		result.Detail = "not found on PATH"
		return result
	}

	if len(spec.Install.VersionCmd) == 0 || spec.Install.VersionRe == "" {
		result.Status = StatusUnverifiable
		result.Detail = "version check is not configured"
		return result
	}

	re, err := regexp.Compile(spec.Install.VersionRe)
	if err != nil {
		result.Status = StatusUnverifiable
		result.Detail = fmt.Sprintf("invalid version expression: %v", err)
		return result
	}

	checkCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(checkCtx, path, spec.Install.VersionCmd...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		result.Status = StatusWrongVersion
		result.Detail = fmt.Sprintf("version command failed: %v", err)
		return result
	}

	match := re.FindStringSubmatch(string(output))
	if len(match) == 0 {
		result.Status = StatusWrongVersion
		result.Detail = "could not parse version output"
		return result
	}
	if len(match) > 1 {
		result.Installed = strings.TrimSpace(match[1])
	} else {
		result.Installed = strings.TrimSpace(match[0])
	}
	if strings.TrimPrefix(result.Installed, "v") != strings.TrimPrefix(result.Expected, "v") {
		result.Status = StatusWrongVersion
		result.Detail = "installed version does not match manifest"
		return result
	}

	result.Status = StatusOK
	return result
}

// Doctor checks every registered tool using PATH lookup.
func Doctor(ctx context.Context, lookup func(string) (string, error)) []DoctorResult {
	names := Names()
	sort.Strings(names)
	results := make([]DoctorResult, 0, len(names))
	for _, name := range names {
		spec := Registry[name]
		path, err := lookup(spec.Binary)
		if err != nil {
			path = ""
		}
		results = append(results, CheckInstalled(ctx, spec, path))
	}
	return results
}
