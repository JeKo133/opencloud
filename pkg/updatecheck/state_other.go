//go:build !linux

package updatecheck

import "fmt"

func InitInstalledState(_, _, _, _, _ string) (InstalledState, error) {
	return InstalledState{}, fmt.Errorf("installed release state is supported only on Linux")
}

func LoadInstalledState(_, _, _ string) (InstalledState, error) {
	return InstalledState{}, fmt.Errorf("installed release state is supported only on Linux")
}
