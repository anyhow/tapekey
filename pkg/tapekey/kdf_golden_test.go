//go:build tapekeygolden

// Opt-in Argon2id tests for package tapekey. Each allocates 1 GiB
// (the v1 parameter set), so they are gated behind the `tapekeygolden`
// build tag to keep default `go test ./...` runs low-memory. Run
// them when you change the KDF code or its dependencies:
//
//	go test -tags=tapekeygolden ./...

package tapekey

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestDeriveKeyV1_Deterministic(t *testing.T) {
	k1, err := DeriveKeyV1("correct horse battery staple")
	if err != nil {
		t.Fatalf("DeriveKeyV1: %v", err)
	}
	k2, err := DeriveKeyV1("correct horse battery staple")
	if err != nil {
		t.Fatalf("DeriveKeyV1: %v", err)
	}
	if !bytes.Equal(k1, k2) {
		t.Fatalf("same passphrase produced different keys:\n  %s\n  %s",
			hex.EncodeToString(k1), hex.EncodeToString(k2))
	}
	if len(k1) != KDFV1KeyLength {
		t.Errorf("key length=%d, want %d", len(k1), KDFV1KeyLength)
	}
}

func TestDeriveKeyV1_DifferentPassphrasesDifferentKeys(t *testing.T) {
	a, err := DeriveKeyV1("alice")
	if err != nil {
		t.Fatalf("DeriveKeyV1 alice: %v", err)
	}
	b, err := DeriveKeyV1("bob")
	if err != nil {
		t.Fatalf("DeriveKeyV1 bob: %v", err)
	}
	if bytes.Equal(a, b) {
		t.Fatalf("different passphrases produced the same key %s", hex.EncodeToString(a))
	}
}

// TestDeriveKeyV1_Golden locks in the (passphrase -> key) mapping
// for the v1 parameter set. If this test fails, the KDF has drifted
// — either the params changed, the salt label changed, or the
// underlying argon2 implementation diverged. Any of those is a format
// break: it needs a new KDF version (KDFV2Label) and a major release,
// because tapes keyed with the old derivation will no longer open.
//
// The vector below is for the v1 derivation with salt label
// "tapekey-v1" (the value adopted when tapekey became a standalone
// tool; opentome uses the same label so the two agree). If you ever
// change the label or parameters again pre-1.0, regenerate: run this
// test on a host with ≥2 GiB free RAM and paste the "got" value into
// wantHex.
func TestDeriveKeyV1_Golden(t *testing.T) {
	const passphrase = "tapekey-golden-vector-v1"
	const wantHex = "4016728ac255b464132065b5fee3cd03bc2782d0f185857c8a4117f411127e0b"
	got, err := DeriveKeyV1(passphrase)
	if err != nil {
		t.Fatalf("DeriveKeyV1: %v", err)
	}
	gotHex := hex.EncodeToString(got)
	if gotHex != wantHex {
		t.Fatalf("KDF drift! got %s, want %s — keys derived after this change will NOT decrypt tapes written before it",
			gotHex, wantHex)
	}
}
