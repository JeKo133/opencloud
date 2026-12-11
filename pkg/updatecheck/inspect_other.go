//go:build !linux

package updatecheck

import "fmt"

func InspectManagedInstallation(_, _, _ string) (ManagedStatus, error) {
	return ManagedStatus{}, fmt.Errorf("managed installation inspection is supported only on Linux")
}
