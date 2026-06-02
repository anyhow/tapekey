package tapekey

import (
	"errors"
	"fmt"
	"strings"
)

// Capabilities reads the Device Encryption Capabilities page from
// device and returns one entry per supported encryption algorithm.
// device is the SCSI generic node (Linux: /dev/sgN).
//
// On non-Linux platforms returns ErrUnsupported.
func Capabilities(device string) ([]Algorithm, error) {
	buf := make([]byte, pageBufferSize)
	cdb := buildSPINCDB(pageDEC, pageBufferSize)
	if err := execSCSI(device, cdb, buf, dirIn); err != nil {
		return nil, err
	}
	return decodeDEC(buf)
}

// Status reads the Data Encryption Status page from device and
// returns the current encryption/decryption modes, algorithm in
// use, and key instance counter. KeyDescriptor is set if the drive
// reports a U-KAD entry.
//
// On non-Linux platforms returns ErrUnsupported.
func ReadStatus(device string) (Status, error) {
	buf := make([]byte, pageBufferSize)
	cdb := buildSPINCDB(pageDES, pageBufferSize)
	if err := execSCSI(device, cdb, buf, dirIn); err != nil {
		return Status{}, err
	}
	return decodeDES(buf)
}

// ReadNextBlockStatus reads the Next Block Encryption Status page
// (NBES) and returns the encryption classification of the block at
// the current tape position. Used after a tape read fails with EIO
// to distinguish "the bytes are encrypted, you need a key" from
// "actual hardware error" — LTFS prints "Tape is encrypted" from the
// same page.
//
// The drive only has a meaningful classification after it has tried
// to read at least one block — call this after a rewind+read attempt,
// not against a freshly-loaded cartridge that hasn't seen any I/O.
//
// On non-Linux platforms returns ErrUnsupported.
func ReadNextBlockStatus(device string) (NextBlockStatus, error) {
	buf := make([]byte, pageBufferSize)
	cdb := buildSPINCDB(pageNBES, pageBufferSize)
	if err := execSCSI(device, cdb, buf, dirIn); err != nil {
		return NextBlockStatus{}, err
	}
	return decodeNBES(buf)
}

// Load installs key on the drive identified by device. After a
// successful return, every subsequent write goes to tape encrypted
// with AES-256-GCM (or the algorithm picked from the drive's
// capabilities) and every read decrypts with the same key,
// transparently at line rate, until Clear is called or the drive
// is power-cycled.
//
// The call sequence is:
//
//  1. Read the Device Encryption Capabilities page; pick an
//     algorithm; validate key length, descriptor length, and any
//     drive-imposed constraints (U-KAD fixed length, KAD format
//     capability, raw-read-mode-control capability).
//  2. Read the Data Encryption Status page to snapshot the current
//     key_instance_counter.
//  3. Build the SDE page and SPOUT it.
//  4. Re-read the Data Encryption Status page; confirm
//     encryption_mode == on and key_instance_counter incremented.
//     Return an error if either check fails — better to surface a
//     load that silently didn't take than to claim success.
//
// On non-Linux platforms returns ErrUnsupported.
func Load(device string, key []byte, opts LoadOptions) error {
	if len(key) == 0 {
		return errors.New("tapekey: empty key refused — use Clear to disable encryption")
	}

	algos, err := Capabilities(device)
	if err != nil {
		return fmt.Errorf("tapekey: querying device capabilities: %w", err)
	}
	if len(algos) == 0 {
		return errors.New("tapekey: drive reports no encryption algorithms")
	}

	algo, err := pickAlgorithm(algos, opts.AlgorithmIndex)
	if err != nil {
		return err
	}
	if !algo.EncryptCapable {
		return fmt.Errorf("tapekey: algorithm index %d does not support encryption", algo.Index)
	}
	if !algo.DecryptCapable {
		return fmt.Errorf("tapekey: algorithm index %d does not support decryption", algo.Index)
	}
	if int(algo.KeyLengthBytes) != len(key) {
		return fmt.Errorf("tapekey: key length mismatch: drive expects %d bytes, got %d",
			algo.KeyLengthBytes, len(key))
	}

	descriptor := opts.KeyDescriptor
	if uint16(len(descriptor)) > algo.MaxUKADLengthBytes {
		return fmt.Errorf("tapekey: key descriptor %q is %d bytes; drive max is %d",
			descriptor, len(descriptor), algo.MaxUKADLengthBytes)
	}
	if algo.UKADFixedLength && descriptor != "" && uint16(len(descriptor)) < algo.MaxUKADLengthBytes {
		// SSP requires the descriptor to be exactly the maximum
		// length when the drive declares ukadf. Pad with spaces;
		// matches stenc.
		descriptor = descriptor + strings.Repeat(" ", int(algo.MaxUKADLengthBytes)-len(descriptor))
	}
	var kadFmt uint8
	if algo.KADFormatCapable {
		kadFmt = kadfASCII
	}

	if opts.RawRead != RawReadDefault && (algo.RDMCControl == 6 || algo.RDMCControl == 7) {
		return errors.New("tapekey: drive does not support raw-read-mode control")
	}

	// Snapshot the key-instance counter so the post-load verify can
	// confirm it incremented. We tolerate a transient unit-attention
	// error here (drive state changed since last access — typical
	// after a tape mount); the SPOUT will retry it implicitly.
	preStatus, err := ReadStatus(device)
	if err != nil && !errors.Is(err, ErrUnitAttention) {
		return fmt.Errorf("tapekey: reading pre-load status: %w", err)
	}

	sde := buildSDE(EncryptOn, DecryptOn, algo.Index, key, descriptor, kadFmt, opts.RawRead, opts.ClearOnDemount)
	cdb := buildSPOUTCDB(pageSDE, uint32(len(sde)))
	if err := execSCSI(device, cdb, sde, dirOut); err != nil {
		return fmt.Errorf("tapekey: SPOUT(SDE) on %s: %w", device, err)
	}

	postStatus, err := ReadStatus(device)
	if err != nil {
		return fmt.Errorf("tapekey: reading post-load status (key may or may not be loaded): %w", err)
	}
	if postStatus.EncryptionMode != EncryptOn {
		return fmt.Errorf("tapekey: drive reports encryption mode %s after load (expected on); key did not take",
			postStatus.EncryptionMode)
	}
	if postStatus.KeyInstanceCounter == preStatus.KeyInstanceCounter && preStatus.EncryptionMode == EncryptOn {
		// If encryption was already on with the same instance
		// counter, the drive may have rejected the new key silently.
		// (A fresh load from "off" can leave the counter at 1 on
		// both sides; only flag when we were already on.)
		return errors.New("tapekey: key instance counter did not increment; new key was not installed")
	}
	return nil
}

// Clear switches the drive back to plaintext I/O. Idempotent —
// running on a drive whose key is already cleared returns nil.
//
// On non-Linux platforms returns ErrUnsupported.
func Clear(device string) error {
	// Build a minimal SDE page with encryption_mode = off and an
	// empty key. Algorithm index is read from the drive so we send a
	// valid one (some drives reject algo=0 even when the key is
	// empty); pick the first encrypt-capable algorithm.
	algos, err := Capabilities(device)
	if err != nil {
		return fmt.Errorf("tapekey: querying device capabilities: %w", err)
	}
	var algoIdx uint8
	for _, a := range algos {
		if a.EncryptCapable {
			algoIdx = a.Index
			break
		}
	}
	if algoIdx == 0 && len(algos) > 0 {
		algoIdx = algos[0].Index
	}

	sde := buildSDE(EncryptOff, DecryptOff, algoIdx, nil, "", 0, RawReadDefault, false)
	cdb := buildSPOUTCDB(pageSDE, uint32(len(sde)))
	if err := execSCSI(device, cdb, sde, dirOut); err != nil {
		return fmt.Errorf("tapekey: SPOUT(SDE) clear on %s: %w", device, err)
	}
	return nil
}

// pickAlgorithm returns the algorithm matching wantIdx, or the only
// encrypt-capable algorithm when wantIdx == 0 and exactly one is
// capable. Errors out when wantIdx == 0 and the drive offers more
// than one encrypt-capable algorithm — we won't pick blindly.
func pickAlgorithm(algos []Algorithm, wantIdx uint8) (Algorithm, error) {
	if wantIdx != 0 {
		for _, a := range algos {
			if a.Index == wantIdx {
				return a, nil
			}
		}
		return Algorithm{}, fmt.Errorf("tapekey: algorithm index %d not supported by drive", wantIdx)
	}
	var capable []Algorithm
	for _, a := range algos {
		if a.EncryptCapable {
			capable = append(capable, a)
		}
	}
	switch len(capable) {
	case 0:
		return Algorithm{}, errors.New("tapekey: drive exposes no encrypt-capable algorithm")
	case 1:
		return capable[0], nil
	default:
		var names []string
		for _, a := range capable {
			names = append(names, fmt.Sprintf("%d (0x%08x)", a.Index, a.SecurityAlgorithmCode))
		}
		return Algorithm{}, fmt.Errorf("tapekey: drive exposes multiple encrypt-capable algorithms (%s); set LoadOptions.AlgorithmIndex explicitly",
			strings.Join(names, ", "))
	}
}
