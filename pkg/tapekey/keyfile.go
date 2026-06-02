package tapekey

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strings"
)

// ParseKeyFile reads a stenc-style hex key file from r and returns the
// 32 raw bytes. The file is the standard "32-byte AES key written as
// 64 hex chars" shape that stenc, IBM ITDT, and most other LTO tools
// use, so a key file authored for any of them roundtrips through here
// untouched:
//
//   - Whitespace (spaces, tabs, newlines) is stripped.
//   - Lines starting with '#' are treated as comments and skipped.
//   - A leading "0x" or "0X" on a hex run is stripped.
//
// Returns an error if the decoded length is not exactly 32 bytes or
// the hex is malformed — we don't truncate, pad, or hash; the caller
// asked for a raw key, they get the raw key or a clear refusal.
func ParseKeyFile(r io.Reader) ([]byte, error) {
	scanner := bufio.NewScanner(r)
	// One-line keys can legitimately be 64 chars; the default 64 KiB
	// buffer is plenty, but be explicit so a future "key + KAD comment
	// block" tweak doesn't silently truncate.
	scanner.Buffer(make([]byte, 0, 4096), 64*1024)

	var b strings.Builder
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "0x")
		line = strings.TrimPrefix(line, "0X")
		// Drop any in-line whitespace stenc's example key files use
		// to break up the 64-char block visually.
		for _, r := range line {
			if r == ' ' || r == '\t' {
				continue
			}
			b.WriteRune(r)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("tapekey: reading key file: %w", err)
	}

	raw, err := hex.DecodeString(b.String())
	if err != nil {
		return nil, fmt.Errorf("tapekey: key file is not valid hex: %w", err)
	}
	if len(raw) != 32 {
		return nil, fmt.Errorf("tapekey: key file decoded to %d bytes; want exactly 32 (256-bit AES key)", len(raw))
	}
	return raw, nil
}

// ReadKeyFile is the path-based convenience wrapper. "-" reads from
// stdin so password-manager pipelines (e.g. `pass show … | tapekey
// load --key-file=- /dev/sg2`) work without a tempfile.
func ReadKeyFile(path string) ([]byte, error) {
	if path == "-" {
		return ParseKeyFile(os.Stdin)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ParseKeyFile(f)
}
