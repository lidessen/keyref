package local

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
)

func TestPutRequireNewAndOpaqueMask(t *testing.T) {
	ctx := context.Background()
	key := bytes.Repeat([]byte{0x41}, 32)
	path := pathForTest(t)
	st, err := Create(path, key)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// Create-only write with OpaqueMask forces "***" even for a long
	// printable value with a known prefix.
	val1 := []byte("sk-proj-TestValue1234567890")
	created, err := st.Put(ctx, "gen-secret", val1, PutOptions{
		Description:      "generated secret",
		AllowedHosts:     []string{"api.example.com"},
		ExpectedCommands: []string{"my-app"},
		AllowArgv:        true,
		RequireNew:       true,
		OpaqueMask:       true,
	})
	if err != nil || !created {
		t.Fatalf("first Put(RequireNew): created=%v err=%v", created, err)
	}
	m1, err := st.Stat(ctx, "gen-secret")
	if err != nil {
		t.Fatal(err)
	}
	if m1.Masked != "***" {
		t.Fatalf("OpaqueMask meta.Masked = %q, want \"***\"", m1.Masked)
	}

	// Second create-only write must fail with ErrEntryExists and leave the
	// old value, description, mask, and policy untouched.
	val2 := []byte("replacement-value-should-never-land")
	created, err = st.Put(ctx, "gen-secret", val2, PutOptions{
		Description:      "overwritten?",
		AllowedHosts:     []string{"evil.example.com"},
		ExpectedCommands: []string{"other-app"},
		AllowArgv:        false,
		RequireNew:       true,
		OpaqueMask:       true,
	})
	if created || !errors.Is(err, ErrEntryExists) {
		t.Fatalf("second Put(RequireNew): created=%v err=%v, want (false, ErrEntryExists)", created, err)
	}
	m2, err := st.Stat(ctx, "gen-secret")
	if err != nil {
		t.Fatal(err)
	}
	if m2.Description != "generated secret" || m2.Masked != "***" || !m2.Policy.AllowArgv ||
		len(m2.Policy.AllowedHosts) != 1 || m2.Policy.AllowedHosts[0] != "api.example.com" ||
		len(m2.Policy.ExpectedCommands) != 1 || m2.Policy.ExpectedCommands[0] != "my-app" {
		t.Fatalf("existing metadata changed after rejected Put(RequireNew): %+v", m2)
	}
	if err := st.Use(ctx, "gen-secret", func(v []byte) error {
		if !bytes.Equal(v, val1) {
			t.Fatalf("existing value changed after rejected Put(RequireNew)")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Also verify OpaqueMask on a login entry.
	user := "alice"
	pw := []byte("LongPrintablePassword!9876")
	created, err = st.Put(ctx, "gen-login", pw, PutOptions{
		Username:    &user,
		URL:         "https://example.test",
		Description: "generated login",
		RequireNew:  true,
		OpaqueMask:  true,
	})
	if err != nil || !created {
		t.Fatalf("login Put(RequireNew): created=%v err=%v", created, err)
	}
	ml, err := st.Stat(ctx, "gen-login")
	if err != nil {
		t.Fatal(err)
	}
	if ml.Type != "login" || ml.Masked != "***" || ml.Username != user || ml.URL != "https://example.test" {
		t.Fatalf("unexpected login meta: %+v", ml)
	}

	// Concurrent create-only writers on two separate Store handles:
	// exactly one must succeed, all others must get ErrEntryExists.
	st2, err := Open(path, key)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()

	const workers = 6
	var wg sync.WaitGroup
	errs := make([]error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			target := st
			if idx%2 == 1 {
				target = st2
			}
			_, errs[idx] = target.Put(ctx, "race-ref", []byte("candidate-secret-value"), PutOptions{
				RequireNew: true,
				OpaqueMask: true,
			})
		}(i)
	}
	wg.Wait()
	var okCount, existCount int
	for _, e := range errs {
		switch {
		case e == nil:
			okCount++
		case errors.Is(e, ErrEntryExists):
			existCount++
		default:
			t.Fatalf("unexpected concurrent error: %v", e)
		}
	}
	if okCount != 1 || existCount != workers-1 {
		t.Fatalf("concurrent Put(RequireNew): ok=%d exists=%d (want 1 and %d)", okCount, existCount, workers-1)
	}
}
