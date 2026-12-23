//go:build !windows

package main

// attachParentConsole is a no-op outside Windows: the process already shares
// the terminal it was started from.
func attachParentConsole() {}
