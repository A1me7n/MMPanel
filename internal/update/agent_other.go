//go:build !linux

package update

import (
	"context"
	"errors"
)

func StartAgent(version string) (func() error, error) { return nil, nil }
func CanUpdateAgent() bool                            { return false }
func StageAgent(context.Context, string, Image) error {
	return errors.New("当前系统不支持 Agent 在线升级")
}
