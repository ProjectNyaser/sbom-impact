//go:build windows

package main

import (
	"syscall"
	"unsafe"
)

var (
	kernel32                  = syscall.NewLazyDLL("kernel32.dll")
	user32                    = syscall.NewLazyDLL("user32.dll")
	procGetConsoleWindow      = kernel32.NewProc("GetConsoleWindow")
	procGetConsoleProcessList = kernel32.NewProc("GetConsoleProcessList")
	procFreeConsole           = kernel32.NewProc("FreeConsole")
	procShowWindow            = user32.NewProc("ShowWindow")
)

// hideOwnConsole hides the console window that Windows created for this
// process when it was started without a terminal (for example a double-click
// in Explorer). When the process shares a console with the shell that
// launched it, the window stays so that shell remains visible; the index
// subcommands run before this is ever called.
func hideOwnConsole() {
	hwnd, _, _ := procGetConsoleWindow.Call()
	if hwnd == 0 {
		return
	}
	var pids [4]uint32
	n, _, _ := procGetConsoleProcessList.Call(uintptr(unsafe.Pointer(&pids[0])), uintptr(len(pids)))
	if n != 1 {
		// The console belongs to the shell that started us; leave it alone.
		return
	}
	const swHide = 0
	procShowWindow.Call(hwnd, swHide)
	procFreeConsole.Call()
}
