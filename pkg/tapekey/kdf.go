package tapekey

import (
	"errors"

	"golang.org/x/crypto/argon2"
)

// V1 KDF constants. FIXED for recovery — a user must be able to
// re-derive the same key from the same passphrase years later, on a
// different host, without guessing parameters. Any change to these
// values is a format break and requires KDFV2Label + a new major
// release.
//
// Rationale:
//
//   - Label "tapekey-v1": the salt bytes. The threat model is one
//     tape, one user, one drive; there is no per-tape salt to record
//     on the tape (we can't write to a tape that isn't yet encrypted)
//     and no per-user salt to back up. Domain separation comes from
//     this literal string. The label is FIXED so the same passphrase
//     always re-derives the same key — that determinism is the
//     recovery contract. Every LTO-Tools program that derives a drive
//     key from a passphrase (including opentome) reuses this exact
//     label, so a tape keyed by one opens under another.
//   - Memory 1 GiB: 2024-era brute-force resistance. Most archival
//     hosts have it; if not, callers see a clean memory-allocation
//     error rather than a silent fallback to a weaker setting.
//   - Time 4, parallelism 4: ~3-5 s on modern hardware.
const (
	KDFV1Label       = "tapekey-v1"
	KDFV1MemoryKiB   = 1 << 20 // 1 GiB
	KDFV1Time        = 4
	KDFV1Parallelism = 4
	KDFV1KeyLength   = 32 // bytes — 256-bit AES key
)

// DeriveKeyV1 returns the 256-bit AES key to load onto an LTO drive,
// derived from passphrase via Argon2id with the fixed v1 parameter
// set. The output bytes are the raw key as sent on the wire (no hex
// encoding).
//
// Cost: ~3-5 s and 1 GiB of memory on first call. Callers should
// surface a one-line "deriving drive key..." status before invoking.
func DeriveKeyV1(passphrase string) ([]byte, error) {
	if passphrase == "" {
		return nil, errors.New("tapekey: empty passphrase refused for key derivation")
	}
	return argon2.IDKey(
		[]byte(passphrase),
		[]byte(KDFV1Label),
		KDFV1Time,
		KDFV1MemoryKiB,
		KDFV1Parallelism,
		KDFV1KeyLength,
	), nil
}
