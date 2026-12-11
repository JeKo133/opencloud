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

// UpdateCommand provides read-only upstream release information.
func UpdateCommand(_ *config.Config) *cobra.Command {
	updateCmd := &cobra.Command{
		Use:     "update",
		Short:   "Inspect available upstream OpenCloud updates",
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
	updateCmd.AddCommand(checkCmd)
	return updateCmd
}

func init() {
	register.AddCommand(UpdateCommand)
}
