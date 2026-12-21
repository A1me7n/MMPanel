//go:build !linux

package main

import "mmpanel/internal/api"

func componentWritesAllowed(string) bool { return false }

func (agentServices) handleComponent(*api.ComponentRequest, string, string, string, string, string) (api.ComponentStatus, string) {
	return api.ComponentStatus{}, "stale"
}
