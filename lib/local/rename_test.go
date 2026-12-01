package local

import (
	"context"
	"errors"
	"sync"
	"testing"
)

func TestRenameLegacyRef(t *testing.T) {
	old, path := legacyStoreForTest(t)
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	store, err := Open(path, keyForTest())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := context.Background()
	if err := store.Rename(ctx, "legacy", "new-ref"); err != nil {
		t.Fatal(err)
	}
	entries, err := store.List(ctx)
	if err != nil || len(entries) != 1 || entries[0].Ref != "new-ref" || entries[0].Incomplete || entries[0].UpdatedAt != 0 {
		t.Fatalf("legacy metadata was not restored under the new ref: %+v, %v", entries, err)
	}
	if err := store.Use(ctx, "new-ref", func(value []byte) error {
		if string(value) != "synthetic-value" {
			t.Error("legacy value changed during rename")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestRenameConcurrentDestination(t *testing.T) {
	path, key := pathForTest(t), keyForTest()
	first, err := Create(path, key)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := Open(path, key)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	ctx := context.Background()
	for _, ref := range []string{"first", "second"} {
		if _, err := first.Put(ctx, ref, []byte("fixture-"+ref), PutOptions{Description: ref}); err != nil {
			t.Fatal(err)
		}
	}
	results := make([]error, 2)
	start := make(chan struct{})
	var writes sync.WaitGroup
	for i, attempt := range []struct {
		store *Store
		ref   string
	}{{first, "first"}, {second, "second"}} {
		writes.Go(func() {
			<-start
			results[i] = attempt.store.Rename(ctx, attempt.ref, "destination")
		})
	}
	close(start)
	writes.Wait()
	destination, err := first.Stat(ctx, "destination")
	if err != nil {
		t.Fatal(err)
	}
	for i, ref := range []string{"first", "second"} {
		_, err := first.Stat(ctx, ref)
		if destination.Description == ref {
			if results[i] != nil || !errors.Is(err, ErrNotFound) {
				t.Fatalf("winning ref %q was not moved: rename %v, stat %v", ref, results[i], err)
			}
		} else if !errors.Is(results[i], ErrEntryExists) || err != nil {
			t.Fatalf("losing ref %q was not preserved: rename %v, stat %v", ref, results[i], err)
		}
	}
	var budget int
	if err := first.db.QueryRow("SELECT writes FROM metadata").Scan(&budget); err != nil || budget != 4 {
		t.Fatalf("write count = %d, want 4, error = %v", budget, err)
	}
}
