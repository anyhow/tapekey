// Package tapekey implements the SCSI Tape Data Encryption (TDE)
// protocol subset needed to drive hardware encryption on LTO-4 and
// later tape drives.
//
// The protocol surface is documented in SPC-5 (SCSI Primary
// Commands) and SSP-3 (SCSI Stream Commands - 3) and is implemented
// by every SSP-capable drive in the field. Four operations are
// exposed:
//
//   - Capabilities: read the Device Encryption Capabilities page
//     (DEC, code 0x10) to discover supported algorithms, key
//     lengths, and KAD format requirements.
//   - ReadStatus: read the Data Encryption Status page (DES, code
//     0x20) to inspect the current encryption mode, algorithm, and
//     key instance counter.
//   - Load: build a Set Data Encryption page (SDE, code 0x10), send
//     it via SPOUT, and read the status back to confirm the key took.
//   - Clear: send an SDE page with encryption_mode = off to return
//     the drive to plaintext I/O.
//
// Transport on Linux is the SG_IO ioctl against the drive's
// /dev/sgN node; on FreeBSD it is CAMIOCOMMAND against /dev/passN.
//
// Passphrase-driven workflows derive the 256-bit AES key via
// DeriveKeyV1 (Argon2id, fixed v1 parameters — see kdf.go). Same
// passphrase yields the same key forever; there is no salt file to
// store.
//
// The package backs the standalone tapekey command (./cmd/tapekey)
// and is importable by any LTO tooling, including opentome.
// See the repository README for the design rationale.
package tapekey
