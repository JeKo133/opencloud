//go:build !linux

package updatecheck

import "fmt"

func DiscoverLocalRelease(_, _, _, _ string, _ bool) (LocalDiscovery, error) {
	return LocalDiscovery{}, fmt.Errorf("local managed release discovery is supported only on Linux")
}
