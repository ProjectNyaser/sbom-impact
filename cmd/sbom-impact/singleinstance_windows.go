//go:build windows

package main

import (
	"errors"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	singleInstanceMutex = `Local\sbom-impact-single-instance`
	mainWindowTitle     = "sbom-impact"
)

var (
	user32            = windows.NewLazySystemDLL("user32.dll")
	procFindWindowW   = user32.NewProc("FindWindowW")
	procShowWindow    = user32.NewProc("ShowWindow")
	procSetForeground = user32.NewProc("SetForegroundWindow")
)

// acquireSingleInstance takes a per-session named mutex for GUI launches.
// A second instance asks the existing main window to show itself and returns
// primary=false so main can exit immediately.
func acquireSingleInstance() (release func(), primary bool) {
	return acquireSingleInstanceNamed(singleInstanceMutex, mainWindowTitle)
}

func acquireSingleInstanceNamed(mutexName, windowTitle string) (release func(), primary bool) {
	name, err := windows.UTF16PtrFromString(mutexName)
	if err != nil {
		return func() {}, true
	}
	handle, err := windows.CreateMutex(nil, false, name)
	if err != nil {
		if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			if handle != 0 {
				_ = windows.CloseHandle(handle)
			}
			activateExistingWindow(windowTitle)
			return func() {}, false
		}
		// If the mutex cannot be created for an unexpected reason, let the app
		// start rather than making it unusable.
		return func() {}, true
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			if handle != 0 {
				_ = windows.CloseHandle(handle)
			}
		})
	}, true
}

// activateExistingWindow restores the already running main window, including
// one hidden to the notification area, and brings it to the foreground.
func activateExistingWindow(windowTitle string) {
	title, err := windows.UTF16PtrFromString(windowTitle)
	if err != nil {
		return
	}
	hwnd, _, _ := procFindWindowW.Call(0, uintptr(unsafe.Pointer(title)))
	if hwnd == 0 {
		return
	}
	const (
		swShow    = 5
		swRestore = 9
	)
	_, _, _ = procShowWindow.Call(hwnd, swShow)
	_, _, _ = procShowWindow.Call(hwnd, swRestore)
	_, _, _ = procSetForeground.Call(hwnd)
}
