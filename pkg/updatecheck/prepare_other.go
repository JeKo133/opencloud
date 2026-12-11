//go:build !linux

package updatecheck

import "fmt"

func PrepareForkRelease(_, _, _, _, _, _ string) (string, error) {
	return "", fmt.Errorf("release preparation is supported only on Linux")
}
