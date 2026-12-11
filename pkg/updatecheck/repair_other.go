//go:build !linux

package updatecheck

import "fmt"

func RepairManagedRelease(_, _ string, _ uint64, _ string) (string, error) {
	return "", fmt.Errorf("managed release repair is supported only on Linux")
}
