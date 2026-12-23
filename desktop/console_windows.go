//go:build windows

package main

import (
	"os"
	"syscall"
)

// attachParentConsole reconnects stdout and stderr to the console of the
// terminal that started this process. The build uses the Windows GUI subsystem
// (no console window when launched from Explorer), so the index subcommands
// call this first to print where the user can see it. When stdout is a pipe or
// a file the caller reads it there, so the inherited handle stays in place.
func attachParentConsole() {
	// When the caller reads stdout (a pipe or a redirection) the inherited
	// handle is already the right one, and replacing it would drop the output.
	if fi, err := os.Stdout.Stat(); err == nil && fi.Mode()&os.ModeCharDevice == 0 {
		return
	}
	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	attach := kernel32.NewProc("AttachConsole")
	const attachParentProcess = ^uintptr(0)
	if r, _, _ := attach.Call(attachParentProcess); r == 0 {
		return
	}
	if f, err := os.OpenFile("CONOUT$", os.O_WRONLY, 0); err == nil {
		os.Stdout = f
		os.Stderr = f
	}
	setCP := kernel32.NewProc("SetConsoleOutputCP")
	setCP.Call(65001)
}
