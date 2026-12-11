//go:build !linux

package updatecheck

import "fmt"

func RollbackManagedRelease(_, _ string, _ uint64, _ string) (string, error) {
	return "", fmt.Errorf("managed release rollback is supported only on Linux")
}

func ResumeManagedRollback(_, _ string, _ uint64, _ string) (string, error) {
	return "", fmt.Errorf("managed rollback recovery is supported only on Linux")
}
