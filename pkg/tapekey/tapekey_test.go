package tapekey

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
)

// fakeExec is an in-memory SCSI executor used by tests in place of
// the real SG_IO call. Callers register a sequence of expected
// commands and their canned responses; each invocation of execSCSI
// pops the next expectation off the queue.
type fakeExec struct {
	t          *testing.T
	steps      []fakeStep
	calls      int
	failOnStep int // -1 to never fail; otherwise return failErr at that index
	failErr    error
}

type fakeStep struct {
	// match conditions
	wantOpcode byte
	wantPage   uint16
	wantDir    scsiDirection

	// for inbound (SPIN) calls: bytes to copy into the data buffer
	respond []byte

	// for outbound (SPOUT) calls: assertion on the data sent
	assertOut func(*testing.T, []byte)
}

func (f *fakeExec) exec(device string, cdb, data []byte, dir scsiDirection) error {
	if f.calls == f.failOnStep {
		f.calls++
		return f.failErr
	}
	if f.calls >= len(f.steps) {
		f.t.Fatalf("unexpected SCSI call #%d to %s (opcode=0x%02x); no more steps queued",
			f.calls, device, cdb[0])
	}
	step := f.steps[f.calls]
	f.calls++

	if cdb[0] != step.wantOpcode {
		f.t.Fatalf("step %d: opcode=0x%02x, want 0x%02x", f.calls-1, cdb[0], step.wantOpcode)
	}
	if dir != step.wantDir {
		f.t.Fatalf("step %d: direction=%d, want %d", f.calls-1, dir, step.wantDir)
	}
	gotPage := binary.BigEndian.Uint16(cdb[2:4])
	if gotPage != step.wantPage {
		f.t.Fatalf("step %d: page=0x%04x, want 0x%04x", f.calls-1, gotPage, step.wantPage)
	}

	if dir == dirIn {
		if len(step.respond) > len(data) {
			f.t.Fatalf("step %d: response (%d bytes) exceeds buffer (%d)", f.calls-1, len(step.respond), len(data))
		}
		copy(data, step.respond)
	}
	if dir == dirOut && step.assertOut != nil {
		step.assertOut(f.t, data)
	}
	return nil
}

// installFakeExec swaps execSCSI for the duration of one subtest.
func installFakeExec(t *testing.T, f *fakeExec) {
	t.Helper()
	old := execSCSI
	execSCSI = f.exec
	t.Cleanup(func() { execSCSI = old })
}

// ltoCapabilities returns a DEC page response matching a typical
// LTO-6 drive: one algorithm (AES-256-GCM-128) at index 1, 32-byte
// key, 32-byte max U-KAD, encrypt+decrypt capable, KAD-format
// capable, U-KAD not fixed, rdmc control supported.
func ltoCapabilitiesPage() []byte {
	desc := makeAlgoDescriptor(1, 32, 32, 12, true, true, true, false, 1, 0x00010014)
	return makeDECPage(desc)
}

func TestLoad_HappyPath(t *testing.T) {
	key := bytes.Repeat([]byte{0xab}, 32)
	fake := &fakeExec{
		t:          t,
		failOnStep: -1,
		steps: []fakeStep{
			// 1. Capabilities query
			{wantOpcode: opcodeSPIN, wantPage: pageDEC, wantDir: dirIn,
				respond: ltoCapabilitiesPage()},
			// 2. Pre-load status snapshot
			{wantOpcode: opcodeSPIN, wantPage: pageDES, wantDir: dirIn,
				respond: makeDESPage(EncryptOff, DecryptOff, 0, 5, "")},
			// 3. SPOUT(SDE) — assert the right page goes out
			{wantOpcode: opcodeSPOUT, wantPage: pageSDE, wantDir: dirOut,
				assertOut: func(t *testing.T, data []byte) {
					if EncryptMode(data[6]) != EncryptOn {
						t.Errorf("SPOUT encryption_mode=%d, want on", data[6])
					}
					if !bytes.Equal(data[20:52], key) {
						t.Errorf("SPOUT key bytes mismatch")
					}
				}},
			// 4. Post-load status: counter incremented to 6, mode on
			{wantOpcode: opcodeSPIN, wantPage: pageDES, wantDir: dirIn,
				respond: makeDESPage(EncryptOn, DecryptOn, 1, 6, "")},
		},
	}
	installFakeExec(t, fake)

	if err := Load("/dev/fake", key, LoadOptions{}); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if fake.calls != 4 {
		t.Errorf("expected 4 SCSI calls, got %d", fake.calls)
	}
}

func TestLoad_WithDescriptor(t *testing.T) {
	key := bytes.Repeat([]byte{0x33}, 32)
	desc := "tape-01"
	fake := &fakeExec{
		t:          t,
		failOnStep: -1,
		steps: []fakeStep{
			{wantOpcode: opcodeSPIN, wantPage: pageDEC, wantDir: dirIn, respond: ltoCapabilitiesPage()},
			{wantOpcode: opcodeSPIN, wantPage: pageDES, wantDir: dirIn,
				respond: makeDESPage(EncryptOff, DecryptOff, 0, 1, "")},
			{wantOpcode: opcodeSPOUT, wantPage: pageSDE, wantDir: dirOut,
				assertOut: func(t *testing.T, data []byte) {
					// kad_format must declare ASCII when drive
					// advertises KAD-format capability.
					if data[10] != kadfASCII {
						t.Errorf("kad_format=0x%02x, want 0x%02x (ASCII)", data[10], kadfASCII)
					}
					// Descriptor must follow the 32-byte key.
					if data[52] != kadTypeUKAD {
						t.Errorf("descriptor type=0x%02x, want 0x%02x", data[52], kadTypeUKAD)
					}
					gotLen := binary.BigEndian.Uint16(data[54:56])
					if gotLen != uint16(len(desc)) {
						t.Errorf("descriptor length=%d, want %d", gotLen, len(desc))
					}
					if string(data[56:56+gotLen]) != desc {
						t.Errorf("descriptor=%q, want %q", data[56:56+gotLen], desc)
					}
				}},
			{wantOpcode: opcodeSPIN, wantPage: pageDES, wantDir: dirIn,
				respond: makeDESPage(EncryptOn, DecryptOn, 1, 2, desc)},
		},
	}
	installFakeExec(t, fake)
	if err := Load("/dev/fake", key, LoadOptions{KeyDescriptor: desc}); err != nil {
		t.Fatalf("Load: %v", err)
	}
}

func TestLoad_PadsShortDescriptor_WhenUKADFFixed(t *testing.T) {
	key := bytes.Repeat([]byte{0x44}, 32)
	desc := "short"
	// Drive advertises ukadf (fixed-length descriptors) with max 32.
	fixedCaps := makeDECPage(makeAlgoDescriptor(1, 32, 32, 0, true, true, true, true, 1, 0x10))
	fake := &fakeExec{
		t:          t,
		failOnStep: -1,
		steps: []fakeStep{
			{wantOpcode: opcodeSPIN, wantPage: pageDEC, wantDir: dirIn, respond: fixedCaps},
			{wantOpcode: opcodeSPIN, wantPage: pageDES, wantDir: dirIn,
				respond: makeDESPage(EncryptOff, DecryptOff, 0, 0, "")},
			{wantOpcode: opcodeSPOUT, wantPage: pageSDE, wantDir: dirOut,
				assertOut: func(t *testing.T, data []byte) {
					gotLen := int(binary.BigEndian.Uint16(data[54:56]))
					if gotLen != 32 {
						t.Errorf("descriptor padded length=%d, want 32", gotLen)
					}
					got := string(data[56 : 56+gotLen])
					if got != desc+strings.Repeat(" ", 32-len(desc)) {
						t.Errorf("padded descriptor=%q, want %q + spaces", got, desc)
					}
				}},
			{wantOpcode: opcodeSPIN, wantPage: pageDES, wantDir: dirIn,
				respond: makeDESPage(EncryptOn, DecryptOn, 1, 1,
					desc+strings.Repeat(" ", 32-len(desc)))},
		},
	}
	installFakeExec(t, fake)
	if err := Load("/dev/fake", key, LoadOptions{KeyDescriptor: desc}); err != nil {
		t.Fatalf("Load: %v", err)
	}
}

func TestLoad_RejectsEmptyKey(t *testing.T) {
	installFakeExec(t, &fakeExec{t: t, failOnStep: -1})
	err := Load("/dev/fake", nil, LoadOptions{})
	if err == nil || !strings.Contains(err.Error(), "empty key") {
		t.Errorf("expected empty-key error, got %v", err)
	}
}

func TestLoad_RejectsKeyLengthMismatch(t *testing.T) {
	fake := &fakeExec{
		t:          t,
		failOnStep: -1,
		steps: []fakeStep{
			{wantOpcode: opcodeSPIN, wantPage: pageDEC, wantDir: dirIn, respond: ltoCapabilitiesPage()},
		},
	}
	installFakeExec(t, fake)
	err := Load("/dev/fake", []byte{1, 2, 3}, LoadOptions{})
	if err == nil || !strings.Contains(err.Error(), "key length mismatch") {
		t.Errorf("expected key-length error, got %v", err)
	}
}

func TestLoad_RejectsTooLongDescriptor(t *testing.T) {
	key := bytes.Repeat([]byte{0xff}, 32)
	fake := &fakeExec{
		t:          t,
		failOnStep: -1,
		steps: []fakeStep{
			{wantOpcode: opcodeSPIN, wantPage: pageDEC, wantDir: dirIn, respond: ltoCapabilitiesPage()},
		},
	}
	installFakeExec(t, fake)
	err := Load("/dev/fake", key, LoadOptions{KeyDescriptor: strings.Repeat("x", 64)})
	if err == nil || !strings.Contains(err.Error(), "max is 32") {
		t.Errorf("expected descriptor-too-long error, got %v", err)
	}
}

func TestLoad_FailsWhenPostLoadModeNotOn(t *testing.T) {
	key := bytes.Repeat([]byte{0x22}, 32)
	fake := &fakeExec{
		t:          t,
		failOnStep: -1,
		steps: []fakeStep{
			{wantOpcode: opcodeSPIN, wantPage: pageDEC, wantDir: dirIn, respond: ltoCapabilitiesPage()},
			{wantOpcode: opcodeSPIN, wantPage: pageDES, wantDir: dirIn,
				respond: makeDESPage(EncryptOff, DecryptOff, 0, 0, "")},
			{wantOpcode: opcodeSPOUT, wantPage: pageSDE, wantDir: dirOut},
			// Drive lies: SPOUT acked but encryption still off.
			{wantOpcode: opcodeSPIN, wantPage: pageDES, wantDir: dirIn,
				respond: makeDESPage(EncryptOff, DecryptOff, 1, 1, "")},
		},
	}
	installFakeExec(t, fake)
	err := Load("/dev/fake", key, LoadOptions{})
	if err == nil || !strings.Contains(err.Error(), "key did not take") {
		t.Errorf("expected key-did-not-take error, got %v", err)
	}
}

func TestLoad_FailsWhenCounterDidNotIncrement_WhileAlreadyOn(t *testing.T) {
	// If the drive was already encrypting and the SPOUT silently
	// did nothing, the instance counter stays put — we must refuse.
	key := bytes.Repeat([]byte{0x55}, 32)
	fake := &fakeExec{
		t:          t,
		failOnStep: -1,
		steps: []fakeStep{
			{wantOpcode: opcodeSPIN, wantPage: pageDEC, wantDir: dirIn, respond: ltoCapabilitiesPage()},
			{wantOpcode: opcodeSPIN, wantPage: pageDES, wantDir: dirIn,
				respond: makeDESPage(EncryptOn, DecryptOn, 1, 7, "")},
			{wantOpcode: opcodeSPOUT, wantPage: pageSDE, wantDir: dirOut},
			{wantOpcode: opcodeSPIN, wantPage: pageDES, wantDir: dirIn,
				respond: makeDESPage(EncryptOn, DecryptOn, 1, 7, "")}, // counter unchanged
		},
	}
	installFakeExec(t, fake)
	err := Load("/dev/fake", key, LoadOptions{})
	if err == nil || !strings.Contains(err.Error(), "counter did not increment") {
		t.Errorf("expected counter-not-incremented error, got %v", err)
	}
}

func TestLoad_PropagatesSenseError(t *testing.T) {
	key := bytes.Repeat([]byte{0x77}, 32)
	scsiErr := parseSense([]byte{0x70, 0, byte(senseDataProtect)})
	fake := &fakeExec{
		t:          t,
		failOnStep: 2, // fail at the SPOUT step
		failErr:    scsiErr,
		steps: []fakeStep{
			{wantOpcode: opcodeSPIN, wantPage: pageDEC, wantDir: dirIn, respond: ltoCapabilitiesPage()},
			{wantOpcode: opcodeSPIN, wantPage: pageDES, wantDir: dirIn,
				respond: makeDESPage(EncryptOff, DecryptOff, 0, 0, "")},
			{wantOpcode: opcodeSPOUT, wantPage: pageSDE, wantDir: dirOut},
		},
	}
	installFakeExec(t, fake)
	err := Load("/dev/fake", key, LoadOptions{})
	if !errors.Is(err, ErrDataProtect) {
		t.Errorf("errors.Is(ErrDataProtect) on wrapped error returned false: %v", err)
	}
}

func TestClear_SendsOffPage(t *testing.T) {
	fake := &fakeExec{
		t:          t,
		failOnStep: -1,
		steps: []fakeStep{
			{wantOpcode: opcodeSPIN, wantPage: pageDEC, wantDir: dirIn, respond: ltoCapabilitiesPage()},
			{wantOpcode: opcodeSPOUT, wantPage: pageSDE, wantDir: dirOut,
				assertOut: func(t *testing.T, data []byte) {
					if EncryptMode(data[6]) != EncryptOff {
						t.Errorf("encryption_mode=%d, want off", data[6])
					}
					if DecryptMode(data[7]) != DecryptOff {
						t.Errorf("decryption_mode=%d, want off", data[7])
					}
					if data[8] != 1 {
						t.Errorf("algorithm_index=%d, want 1 (picked from caps)", data[8])
					}
					if got := binary.BigEndian.Uint16(data[18:20]); got != 0 {
						t.Errorf("key_length=%d, want 0", got)
					}
				}},
		},
	}
	installFakeExec(t, fake)
	if err := Clear("/dev/fake"); err != nil {
		t.Fatalf("Clear: %v", err)
	}
}

func TestPickAlgorithm_AutoSelectSingle(t *testing.T) {
	algos := []Algorithm{{Index: 1, EncryptCapable: true, DecryptCapable: true}}
	a, err := pickAlgorithm(algos, 0)
	if err != nil || a.Index != 1 {
		t.Errorf("got %+v, %v", a, err)
	}
}

func TestPickAlgorithm_RequiresExplicit_WhenMultiple(t *testing.T) {
	algos := []Algorithm{
		{Index: 1, EncryptCapable: true},
		{Index: 2, EncryptCapable: true},
	}
	if _, err := pickAlgorithm(algos, 0); err == nil ||
		!strings.Contains(err.Error(), "multiple encrypt-capable") {
		t.Errorf("expected multi-algo error, got %v", err)
	}
}

func TestPickAlgorithm_ExplicitMatch(t *testing.T) {
	algos := []Algorithm{
		{Index: 1, EncryptCapable: true},
		{Index: 2, EncryptCapable: true},
	}
	a, err := pickAlgorithm(algos, 2)
	if err != nil || a.Index != 2 {
		t.Errorf("got %+v, %v", a, err)
	}
}

func TestReadNextBlockStatus_EncryptedNoKey(t *testing.T) {
	fake := &fakeExec{
		t:          t,
		failOnStep: -1,
		steps: []fakeStep{
			{wantOpcode: opcodeSPIN, wantPage: pageNBES, wantDir: dirIn,
				respond: makeNBESPage(BlockEncStatusNoKey, 1)},
		},
	}
	installFakeExec(t, fake)

	nb, err := ReadNextBlockStatus("/dev/sg99")
	if err != nil {
		t.Fatalf("ReadNextBlockStatus: %v", err)
	}
	if !nb.Status.Encrypted() {
		t.Errorf("Encrypted()=false; want true for status %s", nb.Status)
	}
	if nb.Status != BlockEncStatusNoKey {
		t.Errorf("Status=%s, want no-key", nb.Status)
	}
	if nb.AlgorithmIndex != 1 {
		t.Errorf("AlgorithmIndex=%d, want 1", nb.AlgorithmIndex)
	}
}

func TestReadNextBlockStatus_NotEncrypted(t *testing.T) {
	fake := &fakeExec{
		t:          t,
		failOnStep: -1,
		steps: []fakeStep{
			{wantOpcode: opcodeSPIN, wantPage: pageNBES, wantDir: dirIn,
				respond: makeNBESPage(BlockEncStatusNotEncrypted, 0)},
		},
	}
	installFakeExec(t, fake)

	nb, err := ReadNextBlockStatus("/dev/sg99")
	if err != nil {
		t.Fatalf("ReadNextBlockStatus: %v", err)
	}
	if nb.Status.Encrypted() {
		t.Errorf("Encrypted()=true for plaintext block; want false")
	}
}
