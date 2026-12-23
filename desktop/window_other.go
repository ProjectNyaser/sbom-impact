//go:build !windows

package main

// hideOwnConsole does nothing outside Windows: the window is opened by the
// system toolkit without a console of its own.
func hideOwnConsole() {}
