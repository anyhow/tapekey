package prompt

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadPassphraseFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	cases := []struct {
		name    string
		body    string
		want    string
		wantErr bool
	}{
		{"plain", "hunter2", "hunter2", false},
		{"trailing newline trimmed", "hunter2\n", "hunter2", false},
		{"leading space preserved", "  spaced", "  spaced", false},
		{"empty refused", "", "", true},
		{"only newline refused", "\n", "", true},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			p := filepath.Join(dir, strings.ReplaceAll(c.name, " ", "_"))
			if err := os.WriteFile(p, []byte(c.body), 0o600); err != nil {
				t.Fatalf("WriteFile: %v", err)
			}
			got, err := ReadPassphraseFile(p, nil)
			if (err != nil) != c.wantErr {
				t.Fatalf("err=%v, wantErr=%v", err, c.wantErr)
			}
			if got != c.want {
				t.Fatalf("got %q, want %q", got, c.want)
			}
		})
	}
}

func TestReadPassphraseFileMissing(t *testing.T) {
	t.Parallel()
	_, err := ReadPassphraseFile(filepath.Join(t.TempDir(), "missing"), nil)
	if err == nil {
		t.Fatal("expected error reading missing file, got nil")
	}
}

func TestReadPassphraseFileLoosePermsWarn(t *testing.T) {
	t.Parallel()
	p := filepath.Join(t.TempDir(), "loose")
	if err := os.WriteFile(p, []byte("hunter2"), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	var warn bytes.Buffer
	got, err := ReadPassphraseFile(p, &warn)
	if err != nil {
		t.Fatalf("ReadPassphraseFile: %v", err)
	}
	if got != "hunter2" {
		t.Fatalf("got %q, want hunter2", got)
	}
	if !strings.Contains(warn.String(), "chmod 600") {
		t.Errorf("expected chmod 600 hint in warning, got %q", warn.String())
	}
}

func TestReadPassphraseFileTightPermsSilent(t *testing.T) {
	t.Parallel()
	p := filepath.Join(t.TempDir(), "tight")
	if err := os.WriteFile(p, []byte("hunter2"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	var warn bytes.Buffer
	if _, err := ReadPassphraseFile(p, &warn); err != nil {
		t.Fatalf("ReadPassphraseFile: %v", err)
	}
	if warn.Len() != 0 {
		t.Errorf("expected no warning for 0600 file, got %q", warn.String())
	}
}

func TestPromptPassphraseRefusesNonTTY(t *testing.T) {
	t.Parallel()
	r, _, err := os.Pipe()
	if err != nil {
		t.Fatalf("Pipe: %v", err)
	}
	defer r.Close()
	if _, err := readPassphraseFromTTY(r, "test", false, os.Stderr); err == nil {
		t.Fatal("expected non-TTY refusal, got nil error")
	}
}
