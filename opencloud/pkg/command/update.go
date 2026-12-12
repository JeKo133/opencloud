package command

import (
	"encoding/json"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/opencloud-eu/opencloud/opencloud/pkg/register"
	"github.com/opencloud-eu/opencloud/pkg/config"
	"github.com/opencloud-eu/opencloud/pkg/updatecheck"
	"github.com/opencloud-eu/opencloud/pkg/version"
)

// UpdateCommand provides upstream release inspection and staging.
func UpdateCommand(_ *config.Config) *cobra.Command {
	updateCmd := &cobra.Command{
		Use:     "update",
		Short:   "Inspect and stage upstream OpenCloud updates",
		GroupID: CommandGroupServer,
	}
	var channel string
	var asJSON bool
	checkCmd := &cobra.Command{
		Use:   "check",
		Short: "Check the upstream release channel without installing anything",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			result, err := updatecheck.Check(cmd.Context(), version.GetString(), channel)
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if asJSON {
				return json.NewEncoder(out).Encode(result)
			}
			_, err = fmt.Fprintf(out, "Channel: %s\nInstalled: %s\nLatest upstream: %s\nUpdate available: %t\nCritical installed version: %t\nMajor upgrade: %t\nInstalled ahead: %t\nRelease: %s\nNo files were changed.\n",
				result.Channel, result.Installed, result.Latest, result.UpdateAvailable, result.Critical, result.MajorUpgrade, result.InstalledAhead, result.ReleaseURL)
			return err
		},
	}
	checkCmd.Flags().StringVar(&channel, "channel", version.Edition, "upstream channel to inspect (rolling or stable; no channel switch is performed)")
	checkCmd.Flags().BoolVar(&asJSON, "json", false, "print machine-readable JSON")
	updateCmd.AddCommand(checkCmd, upstreamDownloadCommand(), verifyForkCommand(), installedStateCommand(), prepareForkCommand(), activateForkCommand(), resumeForkCommand(), inspectForkCommand(), rollbackForkCommand(), resumeRollbackCommand(), repairForkCommand(), finalizeRepairCommand(), discoverLocalCommand())
	return updateCmd
}

func init() {
	register.AddCommand(UpdateCommand)
}

func upstreamDownloadCommand() *cobra.Command {
	var channel, requested, output string
	var upstream bool
	cmd := &cobra.Command{
		Use:   "download",
		Short: "Stage a verified upstream binary without installing it",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !upstream {
				return fmt.Errorf("explicit --upstream acknowledgement required; upstream binaries do not contain fork changes")
			}
			if output == "" {
				return fmt.Errorf("an existing output directory is required")
			}
			result, err := updatecheck.DownloadUpstream(cmd.Context(), version.GetString(), channel, requested, output)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Staged: %s\nSHA256: %s\nSize: %d bytes\nNot installed or made executable.\n", result.Path, result.SHA256, result.Size)
			return err
		},
	}
	cmd.Flags().BoolVar(&upstream, "upstream", false, "acknowledge that this is an upstream binary, not a fork build")
	cmd.Flags().StringVar(&channel, "channel", "", "upstream channel (rolling or stable)")
	cmd.Flags().StringVar(&requested, "version", "", "exact advertised release version")
	cmd.Flags().StringVar(&output, "output-dir", "", "existing trusted directory for the staged binary")
	for _, flag := range []string{"channel", "version", "output-dir"} {
		_ = cmd.MarkFlagRequired(flag)
	}
	return cmd
}

func verifyForkCommand() *cobra.Command {
	var key, manifest, signature, binary, stateDir string
	var installedSequence uint64
	cmd := &cobra.Command{
		Use:   "verify",
		Short: "Verify a locally signed fork release without installing it",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			result, err := updatecheck.VerifyForkFiles(key, manifest, signature, binary)
			if err != nil {
				return err
			}
			if stateDir != "" {
				state, err := updatecheck.LoadInstalledState(stateDir, key, version.GetString())
				if err != nil {
					return err
				}
				if err := updatecheck.AssessForkUpdate(result, state.Release.Version, state.Release.Sequence); err != nil {
					return fmt.Errorf("signature valid but update policy rejected release: %w", err)
				}
				if _, err := fmt.Fprintln(cmd.OutOrStdout(), "Update policy: passed (verified installed state; no state changed)"); err != nil {
					return err
				}
			}
			if cmd.Flags().Changed("installed-sequence") {
				if err := updatecheck.AssessForkUpdate(result, version.GetString(), installedSequence); err != nil {
					return fmt.Errorf("signature valid but update policy rejected release: %w", err)
				}
				if _, err := fmt.Fprintln(cmd.OutOrStdout(), "Update policy: passed (supplied sequence; no state changed)"); err != nil {
					return err
				}
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Signature: valid\nChannel: %s\nVersion: %s\nSequence: %d\nSource commit: %s\nSHA256: %s\nBinary verified; not installed.\n",
				result.Channel, result.Version, result.Sequence, result.SourceCommit, result.SHA256)
			return err
		},
	}
	cmd.Flags().StringVar(&key, "public-key", "", "separately trusted Ed25519 PEM public key")
	cmd.Flags().StringVar(&manifest, "manifest", "", "signed release manifest JSON")
	cmd.Flags().StringVar(&signature, "signature", "", "raw Ed25519 manifest signature")
	cmd.Flags().StringVar(&binary, "binary", "", "staged fork binary")
	cmd.Flags().StringVar(&stateDir, "state-dir", "", "assess update policy against protected installed state")
	cmd.Flags().Uint64Var(&installedSequence, "installed-sequence", 0, "optionally assess update policy using a trusted installed sequence; does not persist state")
	cmd.MarkFlagsMutuallyExclusive("state-dir", "installed-sequence")
	for _, flag := range []string{"public-key", "manifest", "signature", "binary"} {
		_ = cmd.MarkFlagRequired(flag)
	}
	return cmd
}

func installedStateCommand() *cobra.Command {
	parent := &cobra.Command{Use: "state", Short: "Provision or inspect local installed release state"}
	var dir, key, manifest, signature string
	initCmd := &cobra.Command{
		Use:   "init",
		Short: "Initialize state for the currently running signed binary (once)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			s, err := updatecheck.InitInstalledState(dir, key, manifest, signature, version.GetString())
			if err != nil {
				return err
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(s)
		},
	}
	initCmd.Flags().StringVar(&manifest, "manifest", "", "signed manifest of the currently running binary")
	initCmd.Flags().StringVar(&signature, "signature", "", "detached manifest signature")
	_ = initCmd.MarkFlagRequired("manifest")
	_ = initCmd.MarkFlagRequired("signature")
	statusCmd := &cobra.Command{
		Use:   "status",
		Short: "Verify and print installed release state",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			s, err := updatecheck.LoadInstalledState(dir, key, version.GetString())
			if err != nil {
				return err
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(s)
		},
	}
	parent.PersistentFlags().StringVar(&dir, "state-dir", "", "existing protected absolute directory (0700)")
	parent.PersistentFlags().StringVar(&key, "public-key", "", "independently trusted public key")
	_ = parent.MarkPersistentFlagRequired("state-dir")
	_ = parent.MarkPersistentFlagRequired("public-key")
	parent.AddCommand(initCmd, statusCmd)
	return parent
}

func prepareForkCommand() *cobra.Command {
	var dir, key, manifest, signature, binary string
	cmd := &cobra.Command{
		Use:   "prepare",
		Short: "Prepare a signed local release in protected staging without installing it",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			path, err := updatecheck.PrepareForkRelease(dir, key, manifest, signature, binary, version.GetString())
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Prepared: %s\nInstalled binary and state unchanged.\n", path)
			return err
		},
	}
	cmd.Flags().StringVar(&dir, "state-dir", "", "existing protected installed-state directory")
	cmd.Flags().StringVar(&key, "public-key", "", "independently trusted public key")
	cmd.Flags().StringVar(&manifest, "manifest", "", "signed candidate manifest")
	cmd.Flags().StringVar(&signature, "signature", "", "detached candidate signature")
	cmd.Flags().StringVar(&binary, "binary", "", "candidate binary")
	for _, flag := range []string{"state-dir", "public-key", "manifest", "signature", "binary"} {
		_ = cmd.MarkFlagRequired(flag)
	}
	return cmd
}

func activateForkCommand() *cobra.Command {
	var root, key string
	var sequence uint64
	var offline bool
	cmd := &cobra.Command{
		Use:   "activate",
		Short: "Experimental: activate a staged release in an offline managed installation",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !offline || sequence == 0 {
				return fmt.Errorf("explicit --offline and a positive --sequence are required; stop all service processes first")
			}
			path, err := updatecheck.ActivateManagedRelease(root, key, sequence, version.GetString())
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Activated: %s\nPrevious generation retained. No service restarted or health check performed.\n", path)
			return err
		},
	}
	cmd.Flags().StringVar(&root, "installation-dir", "", "protected managed installation root containing current")
	cmd.Flags().StringVar(&key, "public-key", "", "independently trusted public key")
	cmd.Flags().Uint64Var(&sequence, "sequence", 0, "sequence of the prepared candidate")
	cmd.Flags().BoolVar(&offline, "offline", false, "confirm that all services are stopped; experimental managed installation only")
	for _, flag := range []string{"installation-dir", "public-key", "sequence"} {
		_ = cmd.MarkFlagRequired(flag)
	}
	return cmd
}

func resumeForkCommand() *cobra.Command {
	var root, key string
	var sequence uint64
	var offline bool
	cmd := &cobra.Command{
		Use:   "resume",
		Short: "Experimental: explicitly complete a published offline release",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !offline || sequence == 0 {
				return fmt.Errorf("explicit --offline and a positive --sequence are required; stop all service processes first")
			}
			path, err := updatecheck.ResumeManagedRelease(root, key, sequence, version.GetString())
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Resumed activation: %s\nPrevious generation retained. No service restarted or health check performed.\n", path)
			return err
		},
	}
	cmd.Flags().StringVar(&root, "installation-dir", "", "protected managed installation root containing current")
	cmd.Flags().StringVar(&key, "public-key", "", "independently trusted public key")
	cmd.Flags().Uint64Var(&sequence, "sequence", 0, "explicit sequence of the published generation")
	cmd.Flags().BoolVar(&offline, "offline", false, "confirm that all services are stopped; experimental recovery only")
	for _, flag := range []string{"installation-dir", "public-key", "sequence"} {
		_ = cmd.MarkFlagRequired(flag)
	}
	return cmd
}

func inspectForkCommand() *cobra.Command {
	var root, key string
	cmd := &cobra.Command{
		Use:   "inspect",
		Short: "Inspect active managed release and retained generation names without changes",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			status, err := updatecheck.InspectManagedInstallation(root, key, version.GetString())
			if err != nil {
				return err
			}
			encoder := json.NewEncoder(cmd.OutOrStdout())
			encoder.SetIndent("", "  ")
			return encoder.Encode(status)
		},
	}
	cmd.Flags().StringVar(&root, "installation-dir", "", "protected managed installation root containing current")
	cmd.Flags().StringVar(&key, "public-key", "", "independently trusted public key")
	_ = cmd.MarkFlagRequired("installation-dir")
	_ = cmd.MarkFlagRequired("public-key")
	return cmd
}

func rollbackForkCommand() *cobra.Command {
	var root, key string
	var sequence uint64
	var offline, compatible bool
	cmd := &cobra.Command{
		Use:   "rollback",
		Short: "Experimental: restore the previous signed generation in an offline installation",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !offline || !compatible || sequence == 0 {
				return fmt.Errorf("explicit --offline, --data-compatible and a positive --sequence are required")
			}
			path, err := updatecheck.RollbackManagedRelease(root, key, sequence, version.GetString())
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Rolled back: %s\nNewer generation retained; maintenance blocked pending recovery. No data restored or service restarted.\n", path)
			return err
		},
	}
	cmd.Flags().StringVar(&root, "installation-dir", "", "protected managed installation root containing current")
	cmd.Flags().StringVar(&key, "public-key", "", "independently trusted public key")
	cmd.Flags().Uint64Var(&sequence, "sequence", 0, "immediately preceding retained release sequence")
	cmd.Flags().BoolVar(&offline, "offline", false, "confirm that all services are stopped")
	cmd.Flags().BoolVar(&compatible, "data-compatible", false, "confirm that configuration and data are compatible or restored from backup")
	for _, flag := range []string{"installation-dir", "public-key", "sequence"} {
		_ = cmd.MarkFlagRequired(flag)
	}
	return cmd
}

func resumeRollbackCommand() *cobra.Command {
	var root, key string
	var sequence uint64
	var offline, compatible bool
	cmd := &cobra.Command{
		Use:   "resume-rollback",
		Short: "Experimental: finish an already recorded offline rollback",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !offline || !compatible || sequence == 0 {
				return fmt.Errorf("explicit --offline, --data-compatible and a positive --sequence are required")
			}
			path, err := updatecheck.ResumeManagedRollback(root, key, sequence, version.GetString())
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Resumed rollback: %s\nMaintenance remains blocked. No data restored or service restarted.\n", path)
			return err
		},
	}
	cmd.Flags().StringVar(&root, "installation-dir", "", "protected managed installation root containing current")
	cmd.Flags().StringVar(&key, "public-key", "", "independently trusted public key")
	cmd.Flags().Uint64Var(&sequence, "sequence", 0, "explicit rollback target recorded in rollback.json")
	cmd.Flags().BoolVar(&offline, "offline", false, "confirm that all services are stopped")
	cmd.Flags().BoolVar(&compatible, "data-compatible", false, "confirm that configuration and data are compatible or restored from backup")
	for _, flag := range []string{"installation-dir", "public-key", "sequence"} {
		_ = cmd.MarkFlagRequired(flag)
	}
	return cmd
}

func repairForkCommand() *cobra.Command {
	var root, key string
	var sequence uint64
	var offline, compatible bool
	cmd := &cobra.Command{
		Use:   "repair",
		Short: "Experimental: activate a newer signed release after an offline rollback",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !offline || !compatible || sequence == 0 {
				return fmt.Errorf("explicit --offline, --data-compatible and a positive --sequence are required")
			}
			path, err := updatecheck.RepairManagedRelease(root, key, sequence, version.GetString())
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Repair activated: %s\nMaintenance remains blocked pending validation. No data restored or service restarted.\n", path)
			return err
		},
	}
	cmd.Flags().StringVar(&root, "installation-dir", "", "protected managed installation root containing current")
	cmd.Flags().StringVar(&key, "public-key", "", "independently trusted public key")
	cmd.Flags().Uint64Var(&sequence, "sequence", 0, "sequence of the newer prepared signed repair")
	cmd.Flags().BoolVar(&offline, "offline", false, "confirm that all services are stopped")
	cmd.Flags().BoolVar(&compatible, "data-compatible", false, "confirm that configuration and data are compatible or restored from backup")
	for _, flag := range []string{"installation-dir", "public-key", "sequence"} {
		_ = cmd.MarkFlagRequired(flag)
	}
	return cmd
}

func finalizeRepairCommand() *cobra.Command {
	var root, key string
	var sequence uint64
	var offline, validated bool
	cmd := &cobra.Command{
		Use:   "finalize-repair",
		Short: "Experimental: archive rollback fence after explicit repair validation",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !offline || !validated || sequence == 0 {
				return fmt.Errorf("explicit --offline, --validated and a positive --sequence are required")
			}
			path, err := updatecheck.FinalizeManagedRepair(root, key, sequence, version.GetString())
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Repair finalized; rejection archived: %s\nMaintenance fence released after operator acknowledgement. No automatic health check performed.\n", path)
			return err
		},
	}
	cmd.Flags().StringVar(&root, "installation-dir", "", "protected managed installation root containing current")
	cmd.Flags().StringVar(&key, "public-key", "", "independently trusted public key")
	cmd.Flags().Uint64Var(&sequence, "sequence", 0, "explicit active validated repair sequence")
	cmd.Flags().BoolVar(&offline, "offline", false, "confirm that all services are stopped")
	cmd.Flags().BoolVar(&validated, "validated", false, "confirm that repair, configuration and data were independently validated")
	for _, flag := range []string{"installation-dir", "public-key", "sequence"} {
		_ = cmd.MarkFlagRequired(flag)
	}
	return cmd
}

func discoverLocalCommand() *cobra.Command {
	var root, distribution, key string
	var prepare bool
	cmd := &cobra.Command{
		Use:   "discover",
		Short: "Discover the highest newer signed release in a local directory",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			result, err := updatecheck.DiscoverLocalRelease(root, distribution, key, version.GetString(), prepare)
			if err != nil {
				return err
			}
			encoder := json.NewEncoder(cmd.OutOrStdout())
			encoder.SetIndent("", "  ")
			return encoder.Encode(result)
		},
	}
	cmd.Flags().StringVar(&root, "installation-dir", "", "protected managed installation root containing current")
	cmd.Flags().StringVar(&distribution, "release-dir", "", "trusted local directory containing release-N bundles")
	cmd.Flags().StringVar(&key, "public-key", "", "independently trusted public key")
	cmd.Flags().BoolVar(&prepare, "prepare", false, "copy verified candidate into protected staging without activation")
	for _, flag := range []string{"installation-dir", "release-dir", "public-key"} {
		_ = cmd.MarkFlagRequired(flag)
	}
	return cmd
}
