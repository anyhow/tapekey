package tapekey

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseKeyFile_PlainHexLine(t *testing.T) {
	want := bytes.Repeat([]byte{0xab}, 32)
	got, err := ParseKeyFile(strings.NewReader(hex.EncodeToString(want)))
	if err != nil {
		t.Fatalf("ParseKeyFile: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("decoded mismatch")
	}
}

func TestParseKeyFile_StripsCommentsAndWhitespace(t *testing.T) {
	want := bytes.Repeat([]byte{0xcd}, 32)
	src := "# stenc-style example key — never reuse\n" +
		"  0x" + hex.EncodeToString(want[:16]) + "\n" +
		"\t" + hex.EncodeToString(want[16:]) + "  \n"
	got, err := ParseKeyFile(strings.NewReader(src))
	if err != nil {
		t.Fatalf("ParseKeyFile: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("decoded = %x, want %x", got, want)
	}
}

func TestParseKeyFile_WrongLengthRejected(t *testing.T) {
	short := strings.Repeat("ab", 16) // 16 bytes, not 32
	if _, err := ParseKeyFile(strings.NewReader(short)); err == nil {
		t.Errorf("expected error on 16-byte key")
	}
	long := strings.Repeat("ab", 48) // 48 bytes
	if _, err := ParseKeyFile(strings.NewReader(long)); err == nil {
		t.Errorf("expected error on 48-byte key")
	}
}

func TestParseKeyFile_BadHexRejected(t *testing.T) {
	if _, err := ParseKeyFile(strings.NewReader("not hex at all!!")); err == nil {
		t.Errorf("expected error on non-hex content")
	}
}

func TestParseKeyFile_EmptyRejected(t *testing.T) {
	if _, err := ParseKeyFile(strings.NewReader("# only a comment\n  \t  \n")); err == nil {
		t.Errorf("expected error on empty key")
	}
}

func TestReadKeyFile_PathRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.hex")
	want := bytes.Repeat([]byte{0x42}, 32)
	if err := os.WriteFile(path, []byte(hex.EncodeToString(want)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadKeyFile(path)
	if err != nil {
		t.Fatalf("ReadKeyFile: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("roundtrip mismatch")
	}
}
