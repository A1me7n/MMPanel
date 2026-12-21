//go:build !linux

package main

import "errors"

func runTerminalSetup([]string) error {
	return errors.New("请在 Linux VPS 本机执行 terminal-setup")
}
