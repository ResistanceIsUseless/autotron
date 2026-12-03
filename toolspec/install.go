package toolspec

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

// InstallAll installs every registered tool at its declared version.
func InstallAll(ctx context.Context, stdout, stderr io.Writer) error {
	names := Names()
	sort.Strings(names)

	var failures []error
	for _, name := range names {
		spec := Registry[name]
		command, args, err := installCommand(spec.Install, runtime.GOOS, os.Geteuid(), exec.LookPath)
		if err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", name, err))
			continue
		}

		fmt.Fprintf(stdout, "Installing %s...\n", name)
		cmd := exec.CommandContext(ctx, command, args...)
		cmd.Stdout = stdout
		cmd.Stderr = stderr
		if err := cmd.Run(); err != nil {
			if spec.Install.Private {
				fmt.Fprintf(stderr, "warning: optional private tool %s was not installed: %v\n", name, err)
				continue
			}
			failures = append(failures, fmt.Errorf("%s: %s %s: %w", name, command, strings.Join(args, " "), err))
		}
	}

	for _, extra := range Extras {
		if err := installExtra(ctx, extra, stdout, stderr); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", extra.Name, err))
		}
	}

	return errors.Join(failures...)
}

func installExtra(ctx context.Context, extra ExtraSpec, stdout, stderr io.Writer) error {
	if extra.GitURL != "" {
		destination := os.Getenv(extra.DestinationEnv)
		if destination == "" {
			home, err := os.UserHomeDir()
			if err != nil {
				return fmt.Errorf("resolve home directory: %w", err)
			}
			destination = filepath.Join(home, filepath.FromSlash(extra.DefaultPath))
		}
		if info, err := os.Stat(destination); err == nil {
			if !info.IsDir() {
				return fmt.Errorf("destination %q exists and is not a directory", destination)
			}
			if _, err := os.Stat(filepath.Join(destination, ".git")); err != nil {
				return fmt.Errorf("destination %q exists but is not a git checkout", destination)
			}
			fmt.Fprintf(stdout, "%s already exists at %s\n", extra.Name, destination)
			return nil
		} else if !os.IsNotExist(err) {
			return fmt.Errorf("check destination %q: %w", destination, err)
		}
		if err := os.MkdirAll(filepath.Dir(destination), 0o755); err != nil {
			return fmt.Errorf("create parent directory for %s: %w", extra.Name, err)
		}
		fmt.Fprintf(stdout, "Installing %s...\n", extra.Name)
		cmd := exec.CommandContext(ctx, "git", "clone", "--depth=1", extra.GitURL, destination)
		cmd.Stdout = stdout
		cmd.Stderr = stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("git clone %s: %w", extra.GitURL, err)
		}
		return nil
	}

	if extra.SystemPkg != "" {
		if runtime.GOOS == "darwin" && extra.HomebrewCask {
			if _, err := exec.LookPath("brew"); err != nil {
				return fmt.Errorf("brew is required to install %s", extra.Name)
			}
			fmt.Fprintf(stdout, "Installing %s...\n", extra.Name)
			cmd := exec.CommandContext(ctx, "brew", "install", "--cask", extra.SystemPkg)
			cmd.Stdout = stdout
			cmd.Stderr = stderr
			if err := cmd.Run(); err != nil {
				return fmt.Errorf("brew install --cask %s: %w", extra.SystemPkg, err)
			}
			return nil
		}

		command, args, err := systemPackageCommand(extra.SystemPkg, runtime.GOOS, os.Geteuid(), exec.LookPath)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Installing %s...\n", extra.Name)
		cmd := exec.CommandContext(ctx, command, args...)
		cmd.Stdout = stdout
		cmd.Stderr = stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("%s %s: %w", command, strings.Join(args, " "), err)
		}
		return nil
	}

	return fmt.Errorf("no extra install source is configured")
}

func installCommand(spec InstallSpec, goos string, euid int, lookPath func(string) (string, error)) (string, []string, error) {
	switch {
	case spec.GoPackage != "":
		if spec.Version == "" {
			return "", nil, fmt.Errorf("Go package has no pinned version")
		}
		return "go", []string{"install", spec.GoPackage + "@" + spec.Version}, nil
	case spec.PipPackage != "":
		if spec.Version == "" {
			return "", nil, fmt.Errorf("pip package has no pinned version")
		}
		python, err := lookPath("python3")
		if err != nil {
			python, err = lookPath("python")
		}
		if err != nil {
			return "", nil, fmt.Errorf("python3 or python is required to install pip package %q", spec.PipPackage)
		}
		return python, []string{"-m", "pip", "install", spec.PipPackage + "==" + spec.Version}, nil
	case spec.SystemPkg != "":
		return systemPackageCommand(spec.SystemPkg, goos, euid, lookPath)
	default:
		return "", nil, fmt.Errorf("no install source is configured")
	}
}

func systemPackageCommand(pkg, goos string, euid int, lookPath func(string) (string, error)) (string, []string, error) {
	candidates := []string{"apt-get", "dnf", "yum", "apk", "brew"}
	switch goos {
	case "darwin":
		candidates = []string{"brew"}
	case "linux":
	default:
		return "", nil, fmt.Errorf("system package installation is unsupported on %s", goos)
	}

	for _, candidate := range candidates {
		if _, err := lookPath(candidate); err != nil {
			continue
		}
		args := []string{"install", "-y", pkg}
		switch candidate {
		case "brew":
			args = []string{"install", pkg}
		case "apk":
			args = []string{"add", "--no-cache", pkg}
		case "apt-get", "dnf", "yum":
			if euid != 0 {
				sudo, err := lookPath("sudo")
				if err != nil {
					return "", nil, fmt.Errorf("%s requires root or sudo to install %q", candidate, pkg)
				}
				return sudo, append([]string{candidate}, args...), nil
			}
		}
		return candidate, args, nil
	}
	return "", nil, fmt.Errorf("no supported system package manager found to install %q", pkg)
}
