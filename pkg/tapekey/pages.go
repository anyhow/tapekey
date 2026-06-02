package tapekey

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// SCSI Tape Data Encryption page codes and protocol constants
// (SPC-5, SSP-3, IBM SG24-5946 §B.7).
const (
	opcodeSPIN  = 0xa2 // Security Protocol In
	opcodeSPOUT = 0xb5 // Security Protocol Out
	protocolTDE = 0x20 // Tape Data Encryption

	pageDEC  = 0x0010 // Device Encryption Capabilities (SPIN)
	pageDES  = 0x0020 // Data Encryption Status (SPIN)
	pageNBES = 0x0021 // Next Block Encryption Status (SPIN)
	pageSDE  = 0x0010 // Set Data Encryption (SPOUT)

	// pageBufferSize is the allocation size for every SPIN response.
	// Matches stenc's SSP_PAGE_ALLOCATION; comfortably above any real
	// drive's reported capability/status page length.
	pageBufferSize = 8192

	// scsiTimeoutMs is the per-command timeout passed through SG_IO.
	// Tape-encryption commands complete in milliseconds; 5 s is
	// generous and matches stenc.
	scsiTimeoutMs = 5000
)

// EncryptMode is the drive's write-side encryption state (page DES /
// SDE field "encryption mode").
type EncryptMode uint8

const (
	EncryptOff      EncryptMode = 0 // writes go to tape unencrypted
	EncryptExternal EncryptMode = 1 // encryption performed by host, drive trusts it
	EncryptOn       EncryptMode = 2 // drive encrypts at line rate
)

func (m EncryptMode) String() string {
	switch m {
	case EncryptOff:
		return "off"
	case EncryptExternal:
		return "external"
	case EncryptOn:
		return "on"
	default:
		return fmt.Sprintf("encrypt(0x%02x)", uint8(m))
	}
}

// DecryptMode is the drive's read-side decryption state.
type DecryptMode uint8

const (
	DecryptOff   DecryptMode = 0 // drive returns ciphertext as-is
	DecryptRaw   DecryptMode = 1 // drive returns ciphertext unmodified (raw)
	DecryptOn    DecryptMode = 2 // drive decrypts using loaded key
	DecryptMixed DecryptMode = 3 // drive decrypts where possible, raw otherwise
)

func (m DecryptMode) String() string {
	switch m {
	case DecryptOff:
		return "off"
	case DecryptRaw:
		return "raw"
	case DecryptOn:
		return "on"
	case DecryptMixed:
		return "mixed"
	default:
		return fmt.Sprintf("decrypt(0x%02x)", uint8(m))
	}
}

// RawReadControl maps to the SDE page "rdmc" field. Controls whether
// the drive will return ciphertext to a reader that has no key
// loaded. Algorithm-default lets the firmware decide; the IBM/HPE LTO
// default is "raw read allowed".
type RawReadControl uint8

const (
	RawReadDefault  RawReadControl = 0 // algorithm/firmware default
	RawReadEnabled  RawReadControl = 1 // explicitly allow raw read
	RawReadDisabled RawReadControl = 2 // explicitly disallow raw read
)

// Algorithm describes one entry in the Device Encryption
// Capabilities page (DEC). Returned by Capabilities so callers can
// pick an index and validate parameters before calling Load.
type Algorithm struct {
	Index                 uint8
	SecurityAlgorithmCode uint32
	KeyLengthBytes        uint16
	MaxUKADLengthBytes    uint16
	MaxAKADLengthBytes    uint16

	EncryptCapable   bool // flags1: encrypt_c == 2 ("capable")
	DecryptCapable   bool // flags1: decrypt_c == 2
	UKADFixedLength  bool // flags2: ukadf — descriptor must be padded to max
	KADFormatCapable bool // flags2: kadf_c — supports ASCII key-name format

	// RDMCControl encodes the rdmc_c capability bits: drive refuses
	// raw-read-mode control if this is 6 or 7 ("control not
	// supported"). Anything else means Load can pass a non-default
	// RawReadControl value.
	RDMCControl uint8
}

// Status is the parsed Data Encryption Status page (DES) returned by
// Status().
type Status struct {
	EncryptionMode     EncryptMode
	DecryptionMode     DecryptMode
	AlgorithmIndex     uint8
	KeyInstanceCounter uint32 // bumps on every successful key change
	KeyDescriptor      string // U-KAD if the drive recorded one; empty otherwise
}

// BlockEncryptionStatus is the drive's classification of the block at
// the current tape position (the "next block to be read"). Sourced
// from the SSP-3/SSP-4 NBES page low nibble of byte 4. Used to
// distinguish "tape was written unencrypted" from "tape is encrypted
// and we have no/wrong key" — the two cases give identical raw read
// errors at the device layer.
type BlockEncryptionStatus uint8

const (
	BlockEncStatusUnknown         BlockEncryptionStatus = 0x0 // drive hasn't classified this block yet
	BlockEncStatusNotLogical      BlockEncryptionStatus = 0x1 // position isn't a logical block (filemark, blank)
	BlockEncStatusNotEncrypted    BlockEncryptionStatus = 0x2 // block is plaintext
	BlockEncStatusAlgoUnsupported BlockEncryptionStatus = 0x3 // encrypted, algorithm the drive can't handle
	BlockEncStatusNoKey           BlockEncryptionStatus = 0x4 // encrypted, no key loaded
	BlockEncStatusDecryptable     BlockEncryptionStatus = 0x5 // encrypted, loaded key decrypts cleanly
	BlockEncStatusRawRead         BlockEncryptionStatus = 0x6 // encrypted, drive returns ciphertext (raw mode)
)

func (s BlockEncryptionStatus) String() string {
	switch s {
	case BlockEncStatusUnknown:
		return "unknown"
	case BlockEncStatusNotLogical:
		return "not a logical block"
	case BlockEncStatusNotEncrypted:
		return "not encrypted"
	case BlockEncStatusAlgoUnsupported:
		return "encrypted (algorithm unsupported)"
	case BlockEncStatusNoKey:
		return "encrypted (no key loaded)"
	case BlockEncStatusDecryptable:
		return "encrypted (key loaded)"
	case BlockEncStatusRawRead:
		return "encrypted (raw read)"
	default:
		return fmt.Sprintf("blockenc(0x%02x)", uint8(s))
	}
}

// Encrypted reports whether s indicates the block is encrypted. Used
// at call sites that want a yes/no answer and don't care about the
// finer-grained reason.
func (s BlockEncryptionStatus) Encrypted() bool {
	switch s {
	case BlockEncStatusAlgoUnsupported, BlockEncStatusNoKey, BlockEncStatusDecryptable, BlockEncStatusRawRead:
		return true
	}
	return false
}

// NextBlockStatus is the parsed Next Block Encryption Status (NBES)
// page returned by ReadNextBlockStatus(). It describes the block at
// the current tape position — useful for "is this tape encrypted?"
// after a read failed with EIO.
type NextBlockStatus struct {
	Status         BlockEncryptionStatus
	AlgorithmIndex uint8
}

// LoadOptions are the optional inputs to Load. The defaults
// (zero value) match the common case: no descriptor, no
// clear-on-demount, algorithm-default raw read.
type LoadOptions struct {
	// KeyDescriptor is the human-readable label stored alongside the
	// key as Unauthenticated KAD (U-KAD). Surfaced by Status on every
	// SPIN DES read. Length is bounded by the drive's
	// Algorithm.MaxUKADLengthBytes; Load returns an error if too
	// long. Empty is fine.
	KeyDescriptor string

	// ClearOnDemount maps to the SDE "ckod" flag. When true, the
	// drive forgets the key the moment a tape is ejected — useful in
	// shared-drive workflows. Default false matches stenc.
	ClearOnDemount bool

	// RawRead controls whether the drive will return ciphertext to a
	// reader with no key loaded. Zero value (RawReadDefault) defers
	// to the drive's algorithm default.
	RawRead RawReadControl

	// AlgorithmIndex pins which algorithm to use when the drive
	// exposes more than one. Zero means "auto-select the only
	// available encrypt-capable algorithm"; Load returns an error
	// if zero and the drive offers multiple.
	AlgorithmIndex uint8
}

// kadType values per SSP-3 table 174.
const (
	kadTypeUKAD = 0x00 // unauthenticated key-associated data
	kadTypeAKAD = 0x01 // authenticated KAD
)

// kadfASCII is the kad_format value declaring that descriptors are
// printable ASCII key names rather than vendor-binary blobs. Set
// only when the drive advertises KAD-format capability.
const kadfASCII = 0x02

// buildSDE returns the raw bytes of a Set Data Encryption page for
// SPOUT. The on-wire layout (SSP-3 table 175):
//
//	+0  u16 page_code (big-endian; 0x0010 for SDE)
//	+2  u16 length (bytes after this header)
//	+4  u8  control: scope=10b (all IT nexus) << 5
//	+5  u8  flags: ceem=01 (no check), rdmc<<4, ckod<<2
//	+6  u8  encryption_mode
//	+7  u8  decryption_mode
//	+8  u8  algorithm_index
//	+9  u8  key_format (0 = plaintext key)
//	+10 u8  kad_format (0 or 0x02 = ASCII key name)
//	+11 7B  reserved (zero)
//	+18 u16 key_length
//	+20 NB  key bytes
//	+...    optional U-KAD descriptor (4-byte header + bytes)
//
// scope=10b and ceem=01 match stenc's choices: the key applies to
// every initiator (so other openers of /dev/nstN see encrypted I/O
// too), and there is no external-encryption-mode check (widest read
// compatibility for tapes written with varying tools).
func buildSDE(
	encMode EncryptMode,
	decMode DecryptMode,
	algoIdx uint8,
	key []byte,
	descriptor string,
	kadFmt uint8,
	rdmc RawReadControl,
	ckod bool,
) []byte {
	const headerLen = 4

	bodyLen := 16 + len(key) // bytes from offset 4 through end of key
	if descriptor != "" {
		bodyLen += 4 + len(descriptor) // kad header + descriptor bytes
	}
	total := headerLen + bodyLen
	buf := make([]byte, total)

	binary.BigEndian.PutUint16(buf[0:2], pageSDE)
	binary.BigEndian.PutUint16(buf[2:4], uint16(bodyLen))

	buf[4] = 2 << 5 // scope = all IT nexus (10b)

	var flags byte = 1 << 6 // ceem = 01 (no check)
	switch rdmc {
	case RawReadEnabled:
		flags |= 2 << 4
	case RawReadDisabled:
		flags |= 3 << 4
	}
	if ckod {
		flags |= 1 << 2
	}
	buf[5] = flags

	buf[6] = byte(encMode)
	buf[7] = byte(decMode)
	buf[8] = algoIdx
	buf[9] = 0       // key_format = plaintext
	buf[10] = kadFmt // 0 or 0x02
	// buf[11..18] reserved (already zero)
	binary.BigEndian.PutUint16(buf[18:20], uint16(len(key)))
	copy(buf[20:20+len(key)], key)

	if descriptor != "" {
		off := 20 + len(key)
		buf[off+0] = kadTypeUKAD
		buf[off+1] = 0 // flags
		binary.BigEndian.PutUint16(buf[off+2:off+4], uint16(len(descriptor)))
		copy(buf[off+4:], descriptor)
	}

	return buf
}

// buildSPINCDB constructs a 12-byte SPIN CDB for the given page
// code, requesting allocLen bytes of response.
func buildSPINCDB(page uint16, allocLen uint32) []byte {
	cdb := []byte{
		opcodeSPIN,
		protocolTDE,
		0, 0, // protocol-specific (page code goes in the next 2 bytes)
		0, 0,
		0, 0, 0, 0, // allocation length (big-endian u32)
		0, 0, // reserved + control
	}
	binary.BigEndian.PutUint16(cdb[2:4], page)
	binary.BigEndian.PutUint32(cdb[6:10], allocLen)
	return cdb
}

// buildSPOUTCDB constructs a 12-byte SPOUT CDB for the SDE page,
// announcing the given parameter-list length.
func buildSPOUTCDB(page uint16, paramLen uint32) []byte {
	cdb := []byte{
		opcodeSPOUT,
		protocolTDE,
		0, 0,
		0, 0,
		0, 0, 0, 0, // parameter list length (big-endian u32)
		0, 0,
	}
	binary.BigEndian.PutUint16(cdb[2:4], page)
	binary.BigEndian.PutUint32(cdb[6:10], paramLen)
	return cdb
}

// decodeDEC parses the Device Encryption Capabilities page returned
// by SPIN(page=0x10) into the list of algorithms the drive supports.
// Returns an error if the buffer is too short to hold a valid page
// header or any algorithm descriptor is truncated.
func decodeDEC(buf []byte) ([]Algorithm, error) {
	if len(buf) < 20 {
		return nil, fmt.Errorf("tapekey: DEC page too short (%d bytes)", len(buf))
	}
	code := binary.BigEndian.Uint16(buf[0:2])
	if code != pageDEC {
		return nil, fmt.Errorf("tapekey: unexpected page code 0x%04x in DEC reply (want 0x%04x)", code, pageDEC)
	}
	pageLen := int(binary.BigEndian.Uint16(buf[2:4]))
	end := 4 + pageLen
	if end > len(buf) {
		// Drive reported more than fit in the allocation; clamp.
		end = len(buf)
	}

	// Algorithm descriptors start at offset 20 (4-byte header +
	// flags + 15 bytes reserved).
	var algos []Algorithm
	off := 20
	for off+4 <= end {
		descLen := int(binary.BigEndian.Uint16(buf[off+2 : off+4]))
		// "length" in the descriptor counts bytes after the 4-byte
		// descriptor header — the full record is 4 + descLen.
		total := 4 + descLen
		if off+total > end {
			return nil, fmt.Errorf("tapekey: algorithm descriptor at offset %d runs past page end", off)
		}
		if total < 24 {
			return nil, fmt.Errorf("tapekey: algorithm descriptor at offset %d too short (%d bytes)", off, total)
		}
		d := buf[off : off+total]

		flags1 := d[4]
		flags2 := d[5]
		flags3 := d[12]

		algos = append(algos, Algorithm{
			Index:                 d[0],
			KeyLengthBytes:        binary.BigEndian.Uint16(d[10:12]),
			MaxUKADLengthBytes:    binary.BigEndian.Uint16(d[6:8]),
			MaxAKADLengthBytes:    binary.BigEndian.Uint16(d[8:10]),
			SecurityAlgorithmCode: binary.BigEndian.Uint32(d[20:24]),

			EncryptCapable:   ((flags1 >> 0) & 0x03) == 2,
			DecryptCapable:   ((flags1 >> 2) & 0x03) == 2,
			KADFormatCapable: ((flags2 >> 3) & 0x01) == 1,
			UKADFixedLength:  ((flags2 >> 1) & 0x01) == 1,
			RDMCControl:      (flags3 >> 1) & 0x07,
		})
		off += total
	}
	return algos, nil
}

// decodeDES parses the Data Encryption Status page (code 0x20).
// Reads the encryption/decryption modes, algorithm in use, key
// instance counter (bumps on every successful key change — used by
// Load to confirm the key took), and the U-KAD descriptor if
// present.
func decodeDES(buf []byte) (Status, error) {
	if len(buf) < 24 {
		return Status{}, fmt.Errorf("tapekey: DES page too short (%d bytes)", len(buf))
	}
	code := binary.BigEndian.Uint16(buf[0:2])
	if code != pageDES {
		return Status{}, fmt.Errorf("tapekey: unexpected page code 0x%04x in DES reply (want 0x%04x)", code, pageDES)
	}
	pageLen := int(binary.BigEndian.Uint16(buf[2:4]))
	end := 4 + pageLen
	if end > len(buf) {
		end = len(buf)
	}

	st := Status{
		EncryptionMode:     EncryptMode(buf[5]),
		DecryptionMode:     DecryptMode(buf[6]),
		AlgorithmIndex:     buf[7],
		KeyInstanceCounter: binary.BigEndian.Uint32(buf[8:12]),
	}

	// KAD list starts at offset 24. The first U-KAD entry (if any)
	// is the human descriptor for the loaded key.
	off := 24
	for off+4 <= end {
		kadKind := buf[off]
		kadLen := int(binary.BigEndian.Uint16(buf[off+2 : off+4]))
		if off+4+kadLen > end {
			break
		}
		if kadKind == kadTypeUKAD && kadLen > 0 {
			st.KeyDescriptor = string(buf[off+4 : off+4+kadLen])
			break
		}
		off += 4 + kadLen
	}
	return st, nil
}

// decodeNBES parses the Next Block Encryption Status page (code
// 0x21). Only the low nibble of byte 4 (encryption status) and byte 5
// (algorithm index) are surfaced — the rest of the page (LOID, KAD
// list) isn't useful for the "tape encrypted?" check we need here.
func decodeNBES(buf []byte) (NextBlockStatus, error) {
	if len(buf) < 6 {
		return NextBlockStatus{}, fmt.Errorf("tapekey: NBES page too short (%d bytes)", len(buf))
	}
	code := binary.BigEndian.Uint16(buf[0:2])
	if code != pageNBES {
		return NextBlockStatus{}, fmt.Errorf("tapekey: unexpected page code 0x%04x in NBES reply (want 0x%04x)", code, pageNBES)
	}
	return NextBlockStatus{
		Status:         BlockEncryptionStatus(buf[4] & 0x0f),
		AlgorithmIndex: buf[5],
	}, nil
}

// SCSI sense keys per SPC-5 §4.5.6. Exposed indirectly via the
// sentinel errors below (use errors.Is) — direct integer comparison
// shouldn't be necessary at the call site.
const (
	senseNoSense        uint8 = 0x0
	senseRecoveredError uint8 = 0x1
	senseNotReady       uint8 = 0x2
	senseMediumError    uint8 = 0x3
	senseHardwareError  uint8 = 0x4
	senseIllegalRequest uint8 = 0x5
	senseUnitAttention  uint8 = 0x6
	senseDataProtect    uint8 = 0x7
	senseBlankCheck     uint8 = 0x8
)

// ErrUnsupported is returned by every hardware operation on
// non-Linux platforms. Declared here (not in the platform-specific
// files) so callers can test errors.Is(err, tapekey.ErrUnsupported)
// regardless of the GOOS the calling binary is built for.
var ErrUnsupported = errors.New("tapekey: SCSI passthrough not supported on this platform (Linux-only)")

// Sentinel errors for the common sense keys. Use errors.Is on the
// return value of Load / Clear / Status to route on these
// rather than parsing the error string.
var (
	ErrNotReady       = errors.New("tapekey: device not ready (no tape loaded?)")
	ErrMediumError    = errors.New("tapekey: medium error")
	ErrHardwareError  = errors.New("tapekey: hardware error")
	ErrIllegalRequest = errors.New("tapekey: illegal request (drive rejected the command)")
	ErrUnitAttention  = errors.New("tapekey: unit attention (state changed; retry)")
	ErrDataProtect    = errors.New("tapekey: data protect (drive in read-only mode?)")
	ErrBlankCheck     = errors.New("tapekey: blank tape")
)

// SCSIError carries a non-zero SCSI command status together with the
// parsed sense data. Use errors.Is to test for ErrNotReady,
// ErrIllegalRequest, etc.
type SCSIError struct {
	SenseKey uint8
	ASC      uint8 // additional sense code
	ASCQ     uint8 // additional sense qualifier
	Raw      []byte
}

func (e *SCSIError) Error() string {
	name := senseKeyName(e.SenseKey)
	return fmt.Sprintf("tapekey: SCSI error: %s (key=0x%x asc=0x%02x ascq=0x%02x)",
		name, e.SenseKey, e.ASC, e.ASCQ)
}

func (e *SCSIError) Is(target error) bool {
	switch target {
	case ErrNotReady:
		return e.SenseKey == senseNotReady
	case ErrMediumError:
		return e.SenseKey == senseMediumError
	case ErrHardwareError:
		return e.SenseKey == senseHardwareError
	case ErrIllegalRequest:
		return e.SenseKey == senseIllegalRequest
	case ErrUnitAttention:
		return e.SenseKey == senseUnitAttention
	case ErrDataProtect:
		return e.SenseKey == senseDataProtect
	case ErrBlankCheck:
		return e.SenseKey == senseBlankCheck
	}
	return false
}

func senseKeyName(k uint8) string {
	switch k {
	case senseNoSense:
		return "no sense"
	case senseRecoveredError:
		return "recovered error"
	case senseNotReady:
		return "not ready"
	case senseMediumError:
		return "medium error"
	case senseHardwareError:
		return "hardware error"
	case senseIllegalRequest:
		return "illegal request"
	case senseUnitAttention:
		return "unit attention"
	case senseDataProtect:
		return "data protect"
	case senseBlankCheck:
		return "blank check"
	default:
		return fmt.Sprintf("sense-key-0x%x", k)
	}
}

// parseSense extracts (key, ASC, ASCQ) from the first sb_len_wr
// bytes the driver wrote into the sense buffer. Supports both the
// fixed (0x70 / 0x71) and descriptor (0x72 / 0x73) sense formats.
// Returns a zero SCSIError on a buffer too short to parse.
func parseSense(sb []byte) *SCSIError {
	if len(sb) == 0 {
		return &SCSIError{}
	}
	resp := sb[0] & 0x7f
	e := &SCSIError{Raw: append([]byte(nil), sb...)}
	switch resp {
	case 0x70, 0x71: // fixed format
		if len(sb) >= 3 {
			e.SenseKey = sb[2] & 0x0f
		}
		if len(sb) >= 13 {
			e.ASC = sb[12]
			e.ASCQ = sb[13]
		}
	case 0x72, 0x73: // descriptor format
		if len(sb) >= 2 {
			e.SenseKey = sb[1] & 0x0f
		}
		if len(sb) >= 4 {
			e.ASC = sb[2]
			e.ASCQ = sb[3]
		}
	}
	return e
}
