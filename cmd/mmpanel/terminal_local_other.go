//go:build !linux

package main

func loadLocalAgentSSH() *localAgentSSH { return nil }
