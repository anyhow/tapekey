package tapekey

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

// makeAlgoDescriptor builds a 24-byte algorithm_descriptor for use
// in test DEC page fixtures.
func makeAlgoDescriptor(
	index uint8,
	keyLen, ukadMax, akadMax uint16,
	encryptCapable, decryptCapable, kadfCapable, ukadFixed bool,
	rdmcControl uint8,
	algoCode uint32,
) []byte {
	d := make([]byte, 24)
	d[0] = index
	binary.BigEndian.PutUint16(d[2:4], 20) // length = total - 4-byte header
	if encryptCapable {
		d[4] |= 2 << 0 // encrypt_c = 10b (capable)
	}
	if decryptCapable {
		d[4] |= 2 << 2 // decrypt_c = 10b
	}
	if kadfCapable {
		d[5] |= 1 << 3
	}
	if ukadFixed {
		d[5] |= 1 << 1
	}
	binary.BigEndian.PutUint16(d[6:8], ukadMax)
	binary.BigEndian.PutUint16(d[8:10], akadMax)
	binary.BigEndian.PutUint16(d[10:12], keyLen)
	d[12] = rdmcControl << 1
	binary.BigEndian.PutUint32(d[20:24], algoCode)
	return d
}

// makeDECPage wraps a list of algorithm descriptors in a complete
// DEC page (4-byte header + 16 bytes flags/reserved + descriptors).
func makeDECPage(descriptors ...[]byte) []byte {
	body := make([]byte, 16) // flags(1) + reserved(15)
	for _, d := range descriptors {
		body = append(body, d...)
	}
	page := make([]byte, 4+len(body))
	binary.BigEndian.PutUint16(page[0:2], pageDEC)
	binary.BigEndian.PutUint16(page[2:4], uint16(len(body)))
	copy(page[4:], body)
	return page
}

// makeDESPage assembles a Data Encryption Status page with the
// given fields and optional U-KAD descriptor.
func makeDESPage(enc EncryptMode, dec DecryptMode, algoIdx uint8, counter uint32, ukad string) []byte {
	body := make([]byte, 20) // through reserved[8] = offsets 4..24
	body[1] = byte(enc)
	body[2] = byte(dec)
	body[3] = algoIdx
	binary.BigEndian.PutUint32(body[4:8], counter)
	if ukad != "" {
		kad := make([]byte, 4+len(ukad))
		kad[0] = kadTypeUKAD
		binary.BigEndian.PutUint16(kad[2:4], uint16(len(ukad)))
		copy(kad[4:], ukad)
		body = append(body, kad...)
	}
	page := make([]byte, 4+len(body))
	binary.BigEndian.PutUint16(page[0:2], pageDES)
	binary.BigEndian.PutUint16(page[2:4], uint16(len(body)))
	copy(page[4:], body)
	return page
}

func TestDecodeDEC_TypicalLTODrive(t *testing.T) {
	// LTO drives typically expose one algorithm: AES-256-GCM at
	// index 1, 32-byte key, 32-byte max U-KAD, encrypt and decrypt
	// capable, KAD-format capable, U-KAD not fixed-length, rdmc
	// control supported (value != 6 && != 7).
	desc := makeAlgoDescriptor(
		1,          // index
		32, 32, 12, // key, ukad max, akad max
		true, true, // encrypt/decrypt capable
		true,       // kadf_c
		false,      // ukadf (not fixed)
		1,          // rdmc_c value (control allowed)
		0x00010014, // AES-256-GCM-128 (illustrative code)
	)
	page := makeDECPage(desc)

	algos, err := decodeDEC(page)
	if err != nil {
		t.Fatalf("decodeDEC: %v", err)
	}
	if len(algos) != 1 {
		t.Fatalf("len(algos)=%d, want 1", len(algos))
	}
	a := algos[0]
	if a.Index != 1 {
		t.Errorf("Index=%d, want 1", a.Index)
	}
	if a.KeyLengthBytes != 32 {
		t.Errorf("KeyLengthBytes=%d, want 32", a.KeyLengthBytes)
	}
	if !a.EncryptCapable || !a.DecryptCapable {
		t.Errorf("expected encrypt+decrypt capable, got %+v", a)
	}
	if !a.KADFormatCapable {
		t.Errorf("expected KAD-format capable")
	}
	if a.UKADFixedLength {
		t.Errorf("UKADFixedLength should be false")
	}
	if a.RDMCControl != 1 {
		t.Errorf("RDMCControl=%d, want 1", a.RDMCControl)
	}
	if a.SecurityAlgorithmCode != 0x00010014 {
		t.Errorf("SecurityAlgorithmCode=0x%x, want 0x00010014", a.SecurityAlgorithmCode)
	}
}

func TestDecodeDEC_MultipleAlgorithms(t *testing.T) {
	a := makeAlgoDescriptor(1, 32, 32, 0, true, true, true, false, 1, 0x10)
	b := makeAlgoDescriptor(2, 16, 16, 0, true, false, false, true, 6, 0x20)
	algos, err := decodeDEC(makeDECPage(a, b))
	if err != nil {
		t.Fatalf("decodeDEC: %v", err)
	}
	if len(algos) != 2 {
		t.Fatalf("len(algos)=%d, want 2", len(algos))
	}
	if algos[1].Index != 2 || algos[1].UKADFixedLength != true || algos[1].RDMCControl != 6 {
		t.Errorf("second algorithm parsed wrong: %+v", algos[1])
	}
	if algos[1].DecryptCapable {
		t.Errorf("expected algorithm 2 not decrypt-capable")
	}
}

func TestDecodeDEC_RejectsBadPageCode(t *testing.T) {
	page := makeDECPage()
	page[1] = 0x99 // corrupt low byte of page code
	if _, err := decodeDEC(page); err == nil {
		t.Errorf("expected error on bad page code")
	}
}

func TestDecodeDES_HappyPath(t *testing.T) {
	page := makeDESPage(EncryptOn, DecryptOn, 1, 42, "mykey-2026-05-27")
	st, err := decodeDES(page)
	if err != nil {
		t.Fatalf("decodeDES: %v", err)
	}
	if st.EncryptionMode != EncryptOn {
		t.Errorf("EncryptionMode=%s, want on", st.EncryptionMode)
	}
	if st.DecryptionMode != DecryptOn {
		t.Errorf("DecryptionMode=%s, want on", st.DecryptionMode)
	}
	if st.AlgorithmIndex != 1 {
		t.Errorf("AlgorithmIndex=%d, want 1", st.AlgorithmIndex)
	}
	if st.KeyInstanceCounter != 42 {
		t.Errorf("KeyInstanceCounter=%d, want 42", st.KeyInstanceCounter)
	}
	if st.KeyDescriptor != "mykey-2026-05-27" {
		t.Errorf("KeyDescriptor=%q, want %q", st.KeyDescriptor, "mykey-2026-05-27")
	}
}

// makeNBESPage assembles a minimal Next Block Encryption Status page
// with the given encryption-status nibble and algorithm index.
func makeNBESPage(encStatus BlockEncryptionStatus, algoIdx uint8) []byte {
	body := []byte{
		(0x3 << 4) | byte(encStatus&0x0f), // compression nibble (don't-care 0x3) | encryption nibble
		algoIdx,
		0, 0, 0, 0, // LOID
	}
	page := make([]byte, 4+len(body))
	binary.BigEndian.PutUint16(page[0:2], pageNBES)
	binary.BigEndian.PutUint16(page[2:4], uint16(len(body)))
	copy(page[4:], body)
	return page
}

func TestDecodeNBES_NotEncrypted(t *testing.T) {
	st, err := decodeNBES(makeNBESPage(BlockEncStatusNotEncrypted, 0))
	if err != nil {
		t.Fatalf("decodeNBES: %v", err)
	}
	if st.Status != BlockEncStatusNotEncrypted {
		t.Errorf("Status=%s, want not encrypted", st.Status)
	}
	if st.Status.Encrypted() {
		t.Errorf("Encrypted()=true, want false for status %s", st.Status)
	}
}

func TestDecodeNBES_EncryptedNoKey(t *testing.T) {
	st, err := decodeNBES(makeNBESPage(BlockEncStatusNoKey, 1))
	if err != nil {
		t.Fatalf("decodeNBES: %v", err)
	}
	if st.Status != BlockEncStatusNoKey {
		t.Errorf("Status=%s, want no-key", st.Status)
	}
	if !st.Status.Encrypted() {
		t.Errorf("Encrypted()=false for no-key status; want true")
	}
	if st.AlgorithmIndex != 1 {
		t.Errorf("AlgorithmIndex=%d, want 1", st.AlgorithmIndex)
	}
}

func TestDecodeNBES_RejectsBadPageCode(t *testing.T) {
	page := makeNBESPage(BlockEncStatusNotEncrypted, 0)
	page[1] = 0x99
	if _, err := decodeNBES(page); err == nil {
		t.Errorf("expected error on bad page code")
	}
}

func TestDecodeDES_NoDescriptor(t *testing.T) {
	page := makeDESPage(EncryptOff, DecryptOff, 0, 0, "")
	st, err := decodeDES(page)
	if err != nil {
		t.Fatalf("decodeDES: %v", err)
	}
	if st.EncryptionMode != EncryptOff || st.KeyDescriptor != "" {
		t.Errorf("unexpected status: %+v", st)
	}
}

func TestBuildSDE_HappyPath(t *testing.T) {
	key := bytes.Repeat([]byte{0xab}, 32)
	page := buildSDE(EncryptOn, DecryptOn, 1, key, "mykey", kadfASCII, RawReadDefault, false)

	if got := binary.BigEndian.Uint16(page[0:2]); got != pageSDE {
		t.Errorf("page_code=0x%04x, want 0x%04x", got, pageSDE)
	}
	if int(binary.BigEndian.Uint16(page[2:4])) != len(page)-4 {
		t.Errorf("length field=%d, want %d", binary.BigEndian.Uint16(page[2:4]), len(page)-4)
	}
	if page[4] != 0x40 { // scope = all IT nexus
		t.Errorf("control=0x%02x, want 0x40", page[4])
	}
	if page[5] != 0x40 { // ceem=01<<6, no rdmc, no ckod
		t.Errorf("flags=0x%02x, want 0x40", page[5])
	}
	if EncryptMode(page[6]) != EncryptOn || DecryptMode(page[7]) != DecryptOn {
		t.Errorf("modes wrong: enc=%d dec=%d", page[6], page[7])
	}
	if page[8] != 1 {
		t.Errorf("algorithm_index=%d, want 1", page[8])
	}
	if page[9] != 0 {
		t.Errorf("key_format=%d, want 0 (plaintext)", page[9])
	}
	if page[10] != kadfASCII {
		t.Errorf("kad_format=0x%02x, want 0x%02x", page[10], kadfASCII)
	}
	if int(binary.BigEndian.Uint16(page[18:20])) != 32 {
		t.Errorf("key_length=%d, want 32", binary.BigEndian.Uint16(page[18:20]))
	}
	if !bytes.Equal(page[20:52], key) {
		t.Errorf("key bytes mismatch")
	}
	// U-KAD descriptor follows the key
	if page[52] != kadTypeUKAD {
		t.Errorf("descriptor type=0x%02x, want 0x%02x", page[52], kadTypeUKAD)
	}
	if int(binary.BigEndian.Uint16(page[54:56])) != len("mykey") {
		t.Errorf("descriptor length=%d, want %d", binary.BigEndian.Uint16(page[54:56]), len("mykey"))
	}
	if string(page[56:]) != "mykey" {
		t.Errorf("descriptor bytes=%q, want %q", page[56:], "mykey")
	}
}

func TestBuildSDE_RawReadFlags(t *testing.T) {
	cases := []struct {
		name    string
		rdmc    RawReadControl
		wantBit byte
	}{
		{"default", RawReadDefault, 0x00},
		{"enabled", RawReadEnabled, 0x20},
		{"disabled", RawReadDisabled, 0x30},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := buildSDE(EncryptOn, DecryptOn, 1, []byte{0}, "", 0, c.rdmc, false)
			got := p[5] & 0x30
			if got != c.wantBit {
				t.Errorf("rdmc bits=0x%02x, want 0x%02x", got, c.wantBit)
			}
		})
	}
}

func TestBuildSDE_CKOD(t *testing.T) {
	p := buildSDE(EncryptOn, DecryptOn, 1, []byte{0}, "", 0, RawReadDefault, true)
	if p[5]&0x04 == 0 {
		t.Errorf("ckod bit not set, flags=0x%02x", p[5])
	}
}

func TestBuildSDE_NoDescriptor_NoTrailingKAD(t *testing.T) {
	key := bytes.Repeat([]byte{0x11}, 32)
	p := buildSDE(EncryptOn, DecryptOn, 1, key, "", 0, RawReadDefault, false)
	wantLen := 20 + 32 // header through end of key, no KAD
	if len(p) != wantLen {
		t.Errorf("len=%d, want %d", len(p), wantLen)
	}
}

func TestParseSense_FixedFormat(t *testing.T) {
	// Fixed-format sense: response=0x70, key=0x05 (illegal request),
	// ASC=0x24 (invalid field in CDB), ASCQ=0x00.
	sb := make([]byte, 18)
	sb[0] = 0x70
	sb[2] = 0x05
	sb[7] = 10 // additional_sense_length
	sb[12] = 0x24
	sb[13] = 0x00

	e := parseSense(sb)
	if e.SenseKey != senseIllegalRequest {
		t.Errorf("SenseKey=0x%x, want 0x%x", e.SenseKey, senseIllegalRequest)
	}
	if e.ASC != 0x24 || e.ASCQ != 0x00 {
		t.Errorf("ASC/ASCQ=0x%02x/0x%02x, want 0x24/0x00", e.ASC, e.ASCQ)
	}
	if !errors.Is(e, ErrIllegalRequest) {
		t.Errorf("errors.Is(ErrIllegalRequest) returned false")
	}
}

func TestParseSense_DescriptorFormat(t *testing.T) {
	// Descriptor-format sense: response=0x72, key=0x02 (not ready),
	// ASC=0x3a (medium not present), ASCQ=0x00.
	sb := []byte{0x72, 0x02, 0x3a, 0x00, 0, 0, 0, 0}
	e := parseSense(sb)
	if e.SenseKey != senseNotReady {
		t.Errorf("SenseKey=0x%x, want 0x%x", e.SenseKey, senseNotReady)
	}
	if !errors.Is(e, ErrNotReady) {
		t.Errorf("errors.Is(ErrNotReady) returned false")
	}
}

func TestParseSense_AllSentinelsRoute(t *testing.T) {
	pairs := []struct {
		key uint8
		err error
	}{
		{senseNotReady, ErrNotReady},
		{senseMediumError, ErrMediumError},
		{senseHardwareError, ErrHardwareError},
		{senseIllegalRequest, ErrIllegalRequest},
		{senseUnitAttention, ErrUnitAttention},
		{senseDataProtect, ErrDataProtect},
		{senseBlankCheck, ErrBlankCheck},
	}
	for _, p := range pairs {
		sb := make([]byte, 18)
		sb[0] = 0x70
		sb[2] = p.key
		e := parseSense(sb)
		if !errors.Is(e, p.err) {
			t.Errorf("sense key 0x%x: errors.Is(%v) returned false", p.key, p.err)
		}
	}
}

func TestSPINSPOUTCDBs(t *testing.T) {
	in := buildSPINCDB(pageDES, pageBufferSize)
	if len(in) != 12 {
		t.Fatalf("SPIN CDB len=%d, want 12", len(in))
	}
	if in[0] != opcodeSPIN || in[1] != protocolTDE {
		t.Errorf("SPIN CDB header wrong: %02x %02x", in[0], in[1])
	}
	if binary.BigEndian.Uint16(in[2:4]) != pageDES {
		t.Errorf("SPIN CDB page=0x%04x, want 0x%04x", binary.BigEndian.Uint16(in[2:4]), pageDES)
	}
	if binary.BigEndian.Uint32(in[6:10]) != pageBufferSize {
		t.Errorf("SPIN CDB alloc=%d, want %d", binary.BigEndian.Uint32(in[6:10]), pageBufferSize)
	}

	out := buildSPOUTCDB(pageSDE, 64)
	if out[0] != opcodeSPOUT || out[1] != protocolTDE {
		t.Errorf("SPOUT CDB header wrong: %02x %02x", out[0], out[1])
	}
	if binary.BigEndian.Uint32(out[6:10]) != 64 {
		t.Errorf("SPOUT CDB paramlen=%d, want 64", binary.BigEndian.Uint32(out[6:10]))
	}
}
