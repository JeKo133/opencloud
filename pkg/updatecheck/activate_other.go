//go:build !linux

package updatecheck

import "fmt"

func ActivateManagedRelease(_, _ string, _ uint64, _ string) (string, error) {
	return "", fmt.Errorf("managed release activation is supported only on Linux")
}

func ResumeManagedRelease(_, _ string, _ uint64, _ string) (string, error) {
	return "", fmt.Errorf("managed release recovery is supported only on Linux")
}
