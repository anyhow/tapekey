package tapekey

import "testing"

func TestDeriveKeyV1_RejectsEmpty(t *testing.T) {
	t.Parallel()
	if _, err := DeriveKeyV1(""); err == nil {
		t.Fatal("expected error for empty passphrase, got nil")
	}
}

// The memory-heavy Argon2id tests — shape/determinism, the locked-in
// golden vector, and the "different passphrases yield different
// keys" check — live in kdf_golden_test.go behind the `tapekeygolden`
// build tag. They each allocate 1 GiB (the v1 spec parameter set),
// so default `go test ./...` skips them entirely to keep low-memory
// dev boxes happy. Run them on demand with:
//
//	go test -tags=tapekeygolden ./pkg/tapekey/...
//
// The KDF body itself is a thin wrapper over argon2.IDKey; the
// load-bearing assertion is the golden vector, which only needs to
// run when the KDF code or its dependencies actually change.
