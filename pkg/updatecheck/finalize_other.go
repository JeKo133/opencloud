//go:build !linux

package updatecheck

import "fmt"

func FinalizeManagedRepair(_, _ string, _ uint64, _ string) (string, error) {
	return "", fmt.Errorf("managed repair finalization is supported only on Linux")
}
