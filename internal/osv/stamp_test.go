package osv

import (
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
)

func TestDataStampMissingFileIsEmpty(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("OSV_DATA_DIR", dir)
	if stamp := DataStamp("npm"); stamp != "" {
		t.Fatalf("missing database stamp = %q, want empty", stamp)
	}
	if stamp := DataStamp("no-such-ecosystem"); stamp != "" {
		t.Fatalf("unknown ecosystem stamp = %q, want empty", stamp)
	}
}

func TestDataStampChangesWithRecords(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("OSV_DATA_DIR", dir)
	writeTestData(t, "npm", filepath.Join(dir, "npm.sqlite"), []map[string]any{lodashRecord(), vueRecord()})

	stamp := DataStamp("npm")
	if stamp == "" {
		t.Fatal("stamp for a readable database must not be empty")
	}
	if stamp != "2026-01-01T00:00:00Z|2" {
		t.Fatalf("stamp = %q", stamp)
	}
	if again := DataStamp("npm"); again != stamp {
		t.Fatalf("stamp is not stable: %q vs %q", stamp, again)
	}

	// Changing a record's modified timestamp changes the stamp.
	db, err := sql.Open("sqlite", sqliteWritableDSN(filepath.Join(dir, "npm.sqlite")))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("UPDATE records SET modified = '2026-02-01T00:00:00Z' WHERE id = 'GHSA-test-vue'"); err != nil {
		db.Close()
		t.Fatal(err)
	}
	db.Close()
	changed := DataStamp("npm")
	if changed == "" || changed == stamp {
		t.Fatalf("stamp did not change after record update: %q -> %q", stamp, changed)
	}
	if !strings.HasPrefix(changed, "2026-02-01T00:00:00Z|") {
		t.Fatalf("stamp does not reflect the newest modified value: %q", changed)
	}

	// Adding a record changes the count part of the stamp.
	db, err = sql.Open("sqlite", sqliteWritableDSN(filepath.Join(dir, "npm.sqlite")))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO records (id, modified) VALUES ('GHSA-test-extra', '2026-01-15T00:00:00Z')"); err != nil {
		db.Close()
		t.Fatal(err)
	}
	db.Close()
	added := DataStamp("npm")
	if added != "2026-02-01T00:00:00Z|3" || added == changed {
		t.Fatalf("stamp after insert = %q (was %q)", added, changed)
	}
}
