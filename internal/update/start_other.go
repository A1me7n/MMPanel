//go:build !linux

package update

func Start(dbPath, version string) (func() error, error) { return nil, nil }
