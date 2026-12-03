package toolspec

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInstallCommandUsesPinnedVersions(t *testing.T) {
	tests := []struct {
		name     string
		spec     InstallSpec
		goos     string
		euid     int
		lookPath func(string) (string, error)
		wantCmd  string
		wantArgs []string
	}{
		{
			name:     "go",
			spec:     InstallSpec{GoPackage: "example.com/tool", Version: "v1.2.3"},
			wantCmd:  "go",
			wantArgs: []string{"install", "example.com/tool@v1.2.3"},
		},
		{
			name: "pip",
			spec: InstallSpec{PipPackage: "example-tool", Version: "2.3.4"},
			lookPath: func(name string) (string, error) {
				if name != "python3" {
					t.Fatalf("unexpected lookup %q", name)
				}
				return "/usr/bin/python3", nil
			},
			wantCmd:  "/usr/bin/python3",
			wantArgs: []string{"-m", "pip", "install", "example-tool==2.3.4"},
		},
		{
			name: "homebrew",
			spec: InstallSpec{SystemPkg: "nmap"},
			goos: "darwin",
			lookPath: func(name string) (string, error) {
				return "/opt/homebrew/bin/" + name, nil
			},
			wantCmd:  "brew",
			wantArgs: []string{"install", "nmap"},
		},
		{
			name: "apt with sudo",
			spec: InstallSpec{SystemPkg: "nmap"},
			goos: "linux",
			euid: 1000,
			lookPath: func(name string) (string, error) {
				switch name {
				case "apt-get", "sudo":
					return "/usr/bin/" + name, nil
				default:
					return "", os.ErrNotExist
				}
			},
			wantCmd:  "/usr/bin/sudo",
			wantArgs: []string{"apt-get", "install", "-y", "nmap"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lookPath := tt.lookPath
			if lookPath == nil {
				lookPath = func(string) (string, error) { return "", os.ErrNotExist }
			}
			cmd, args, err := installCommand(tt.spec, tt.goos, tt.euid, lookPath)
			if err != nil {
				t.Fatal(err)
			}
			if cmd != tt.wantCmd || strings.Join(args, "\x00") != strings.Join(tt.wantArgs, "\x00") {
				t.Fatalf("installCommand() = %q %q, want %q %q", cmd, args, tt.wantCmd, tt.wantArgs)
			}
		})
	}
}

func TestCheckInstalledReportsVersions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tool")
	if err := os.WriteFile(path, []byte("#!/bin/sh\necho 'tool version: 1.2.3'\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	spec := ToolSpec{
		Name:   "tool",
		Binary: "tool",
		Install: InstallSpec{
			Version:    "v1.2.3",
			VersionCmd: []string{"--version"},
			VersionRe:  `tool version: v?([\d.]+)`,
		},
	}
	if got := CheckInstalled(context.Background(), spec, path); got.Status != StatusOK {
		t.Fatalf("expected ok status, got %+v", got)
	}

	spec.Install.Version = "v2.0.0"
	if got := CheckInstalled(context.Background(), spec, path); got.Status != StatusWrongVersion {
		t.Fatalf("expected wrong-version status, got %+v", got)
	}
}

func TestCheckInstalledReportsMissingAndUnverifiable(t *testing.T) {
	spec := ToolSpec{Name: "tool", Binary: "tool"}
	if got := CheckInstalled(context.Background(), spec, ""); got.Status != StatusMissing {
		t.Fatalf("expected missing status, got %+v", got)
	}
	if got := CheckInstalled(context.Background(), spec, "/bin/true"); got.Status != StatusUnverifiable {
		t.Fatalf("expected unverifiable status, got %+v", got)
	}
}

func TestInstallExtraSkipsExistingSecListsCheckout(t *testing.T) {
	destination := filepath.Join(t.TempDir(), "SecLists")
	if err := os.MkdirAll(filepath.Join(destination, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TOOLSPEC_TEST_SECLISTS", destination)

	var output strings.Builder
	err := installExtra(context.Background(), ExtraSpec{
		Name:           "SecLists",
		GitURL:         "https://example.invalid/SecLists.git",
		DestinationEnv: "TOOLSPEC_TEST_SECLISTS",
		DefaultPath:    ".autotron/wordlists/SecLists",
	}, &output, &output)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "already exists") {
		t.Fatalf("expected existing checkout message, got %q", output.String())
	}
}

func TestInstallExtraRejectsNonCheckoutDestination(t *testing.T) {
	destination := filepath.Join(t.TempDir(), "SecLists")
	if err := os.MkdirAll(destination, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TOOLSPEC_TEST_SECLISTS", destination)

	err := installExtra(context.Background(), ExtraSpec{
		Name:           "SecLists",
		GitURL:         "https://example.invalid/SecLists.git",
		DestinationEnv: "TOOLSPEC_TEST_SECLISTS",
		DefaultPath:    ".autotron/wordlists/SecLists",
	}, &strings.Builder{}, &strings.Builder{})
	if err == nil || !strings.Contains(err.Error(), "not a git checkout") {
		t.Fatalf("expected non-checkout error, got %v", err)
	}
}
