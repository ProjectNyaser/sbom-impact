package paths

import (
	"io"
	"os"
	"path/filepath"
)

// LogRotateBytes is the size threshold above which app.log is rotated to
// app.log.1 on the next OpenLog.
const LogRotateBytes = 1 << 20 // 1 MiB

// LogDir returns <root>/data/logs.
func LogDir() string {
	return filepath.Join(Root(), "data", "logs")
}

// LogPath returns <root>/data/logs/app.log.
func LogPath() string {
	return filepath.Join(LogDir(), "app.log")
}

// OpenLog opens the application log for appending, creating the log directory
// as needed. When app.log already exists and is larger than LogRotateBytes it
// is first renamed to app.log.1 (replacing any previous app.log.1).
func OpenLog() (io.WriteCloser, error) {
	dir := LogDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "app.log")
	if info, err := os.Stat(path); err == nil && info.Size() > LogRotateBytes {
		backup := path + ".1"
		if err := os.Remove(backup); err != nil && !os.IsNotExist(err) {
			return nil, err
		}
		if err := os.Rename(path, backup); err != nil {
			return nil, err
		}
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, err
	}
	return f, nil
}
