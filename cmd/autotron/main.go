// Command autotron runs deterministic tool chains with scope enforcement
// and hash-chained audit logging.
//
// Usage:
//
//	autotron run chains/recon-basic.yaml --target example.com --scope engagement.yaml
//	autotron validate chains/recon-basic.yaml
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/ResistanceIsUseless/zoidberg/pkg/audit"
	pkgscope "github.com/ResistanceIsUseless/zoidberg/pkg/scope"
	"github.com/resistanceisuseless/autotron"
	"github.com/resistanceisuseless/autotron/internal/loader"
	"github.com/resistanceisuseless/autotron/toolspec"
)

var (
	scopeFile    string
	target       string
	auditDir     string
	logLevel     string
	outputFormat string
	inputFlags   []string
	autoApprove  bool
	version      = "dev"
)

func main() {
	rootCmd := &cobra.Command{
		Use:   "autotron",
		Short: "Deterministic tool-chain execution engine",
		Long:  "Executes security tool chains with scope enforcement and audit logging. Zero LLM calls.",
	}

	rootCmd.PersistentFlags().StringVar(&logLevel, "log-level", "info", "log level (debug, info, warn, error)")

	rootCmd.AddCommand(runCmd())
	rootCmd.AddCommand(validateCmd())
	rootCmd.AddCommand(versionCmd())
	rootCmd.AddCommand(toolsCmd())
	rootCmd.AddCommand(doctorCmd())

	if err := rootCmd.Execute(); err != nil {
		os.Exit(1)
	}
}

func runCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "run <chain.yaml>",
		Short: "Execute a chain against a target",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(target) == "" {
				return fmt.Errorf("--target is required")
			}

			logger := setupLogger()
			chainPath := args[0]

			chain, err := loader.LoadChain(chainPath)
			if err != nil {
				return fmt.Errorf("load chain: %w", err)
			}

			runner := &autotron.Runner{Logger: logger}

			// Wire approval function.
			if autoApprove {
				runner.ApprovalFn = autotron.AutoApproveAll()
			} else {
				runner.ApprovalFn = autotron.DefaultInteractiveApproval()
			}

			// Load scope if provided.
			if scopeFile != "" {
				scope, err := pkgscope.Load(scopeFile)
				if err != nil {
					return fmt.Errorf("load scope: %w", err)
				}
				runner.Scope = scope
			} else if chain.ScopeRequired {
				return fmt.Errorf("chain %q requires scope but --scope was not provided", chain.Name)
			}

			// Initialize audit logger.
			dir := strings.TrimSpace(auditDir)
			if dir == "" {
				home, _ := os.UserHomeDir()
				dir = home + "/.autotron/audit"
			}
			al, err := audit.NewLogger(dir)
			if err != nil {
				logger.Warn("failed to initialize audit logger", "dir", dir, "error", err)
			} else {
				runner.AuditLog = al
				defer al.Close()
			}

			ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
			defer cancel()

			logger.Info("running chain",
				"chain", chain.Name,
				"target", target,
				"steps", len(chain.Steps),
				"scope_file", scopeFile,
			)

			// Parse --input key=value flags.
			inputs := make(map[string]string)
			for _, kv := range inputFlags {
				if k, v, ok := strings.Cut(kv, "="); ok {
					inputs[k] = v
				} else {
					return fmt.Errorf("invalid --input format %q (expected key=value)", kv)
				}
			}

			var result autotron.Result
			if len(inputs) > 0 {
				result, err = runner.Run(ctx, chain, target, inputs)
			} else {
				result, err = runner.RunSimple(ctx, chain, target)
			}
			if err != nil {
				return fmt.Errorf("chain failed: %w", err)
			}

			// Format output.
			switch outputFormat {
			case "markdown":
				if err := autotron.FormatMarkdown(os.Stdout, result); err != nil {
					return fmt.Errorf("format markdown: %w", err)
				}
			case "html":
				if err := autotron.FormatHTML(os.Stdout, result); err != nil {
					return fmt.Errorf("format html: %w", err)
				}
			default: // "jsonl"
				if err := autotron.FormatJSONL(os.Stdout, result); err != nil {
					return fmt.Errorf("format jsonl: %w", err)
				}
			}

			// Always write stderr separately.
			for _, sr := range result.Steps {
				if len(sr.Stderr) > 0 {
					fmt.Fprintf(os.Stderr, "[%s stderr] %s", sr.StepID, string(sr.Stderr))
				}
			}

			logger.Info("chain complete",
				"chain", chain.Name,
				"steps", len(result.Steps),
				"elapsed", result.Elapsed,
			)

			return nil
		},
	}

	cmd.Flags().StringVar(&target, "target", "", "target domain, IP, or URL")
	cmd.Flags().StringVar(&scopeFile, "scope", "", "path to engagement scope YAML")
	cmd.Flags().StringVar(&auditDir, "audit-dir", "", "directory for audit JSONL (default ~/.autotron/audit)")
	cmd.Flags().StringVar(&outputFormat, "output-format", "jsonl", "output format: jsonl, markdown, html")
	cmd.Flags().StringArrayVar(&inputFlags, "input", nil, "named input as key=value (repeatable)")
	cmd.Flags().BoolVar(&autoApprove, "yes", false, "auto-approve all approval gates")
	_ = cmd.MarkFlagRequired("target")
	return cmd
}

func validateCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "validate <chain.yaml>",
		Short: "Validate a chain definition without executing",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			chain, err := loader.LoadChain(args[0])
			if err != nil {
				return fmt.Errorf("invalid chain: %w", err)
			}
			fmt.Printf("Chain %q is valid: %d steps\n", chain.Name, len(chain.Steps))
			for i, step := range chain.Steps {
				id := step.ID
				if id == "" {
					id = fmt.Sprintf("step-%d", i)
				}
				fmt.Printf("  %s: %s %s\n", id, step.Tool, strings.Join(step.Args, " "))
			}
			return nil
		},
	}
}

func versionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print version",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Printf("autotron %s\n", version)
		},
	}
}

func toolsCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "tools",
		Short: "Manage tools declared in the canonical manifest",
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "install",
		Short: "Install all manifest tools at their pinned versions",
		RunE: func(cmd *cobra.Command, args []string) error {
			return toolspec.InstallAll(cmd.Context(), cmd.OutOrStdout(), cmd.ErrOrStderr())
		},
	})
	return cmd
}

func doctorCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "doctor",
		Short: "Check installed tools against the canonical manifest",
		RunE: func(cmd *cobra.Command, args []string) error {
			results := toolspec.Doctor(cmd.Context(), func(binary string) (string, error) {
				return exec.LookPath(autotron.ResolveTool(cmd.Context(), binary))
			})

			failed := false
			for _, result := range results {
				version := result.Installed
				if version == "" {
					version = "-"
				}
				expected := result.Expected
				if expected == "" {
					expected = "-"
				}
				fmt.Fprintf(cmd.OutOrStdout(), "%-22s %-15s installed=%-12s expected=%-12s %s\n",
					result.Name, result.Status, version, expected, result.Detail)
				if result.Status == toolspec.StatusMissing || result.Status == toolspec.StatusWrongVersion {
					failed = true
				}
			}
			if failed {
				return fmt.Errorf("one or more tools are missing or have the wrong version")
			}
			return nil
		},
	}
}

func setupLogger() *slog.Logger {
	var level slog.Level
	switch logLevel {
	case "debug":
		level = slog.LevelDebug
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	default:
		level = slog.LevelInfo
	}
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
}
