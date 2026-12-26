//go:build windows

package main

import (
	"fmt"
	"os"
	"testing"
)

func TestSingleInstanceLock(t *testing.T) {
	name := fmt.Sprintf(`Local\sbom-impact-test-%d`, os.Getpid())
	title := "sbom-impact-single-instance-test-no-window"

	release, primary := acquireSingleInstanceNamed(name, title)
	if !primary {
		t.Fatal("first acquire should be primary")
	}
	if _, second := acquireSingleInstanceNamed(name, title); second {
		t.Fatal("second acquire should not be primary")
	}
	release()
	release()

	releaseAgain, primaryAgain := acquireSingleInstanceNamed(name, title)
	if !primaryAgain {
		t.Fatal("acquire after release should be primary")
	}
	releaseAgain()
}
