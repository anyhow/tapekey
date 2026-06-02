// Package prompt reads passphrases from a file or the controlling
// terminal. It is the tapekey binary's local copy of the helper
// opentome keeps in internal/crypt, so the two tools prompt
// identically without tapekey depending on opentome.
package prompt

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/term"
)

// ReadPassphraseFile loads a passphrase from path. A single trailing
// newline is trimmed (so an `echo "pw" > pw.txt` workflow works) but
// no other whitespace is touched — passphrases with leading or
// embedded spaces round-trip unchanged. An empty file is refused.
//
// When warn is non-nil and the file is group- or world-readable the
// helper prints an advisory line to it before returning the
// passphrase. The read still succeeds — we trust the user but surface
// the looseness, matching what gpg / openssh do for private keys. Set
// warn = nil to silence the check (test code, or callers that already
// handled the warning upstream).
func ReadPassphraseFile(path string, warn io.Writer) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("reading passphrase file %s: %w", path, err)
	}
	if warn != nil {
		if msg := looseModeWarning(path, info.Mode()); msg != "" {
			fmt.Fprintln(warn, msg)
		}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("reading passphrase file %s: %w", path, err)
	}
	b = bytes.TrimSuffix(b, []byte{'\n'})
	if len(b) == 0 {
		return "", fmt.Errorf("passphrase file %s is empty", path)
	}
	return string(b), nil
}

// looseModeWarning returns a one-line advisory when path's mode is
// group- or world-readable, and "" when the mode is owner-only (0600
// and friends). Bare permission bits only — symlinks, ACLs, and
// SELinux contexts are out of scope.
func looseModeWarning(path string, mode os.FileMode) string {
	perm := mode.Perm()
	if perm&0o077 == 0 {
		return ""
	}
	return fmt.Sprintf("warning: passphrase file %s has mode %#o; group/world can read it. `chmod 600 %s` is recommended.",
		path, perm, path)
}

// PromptPassphrase reads a passphrase from the controlling TTY with
// no echo. When confirm is true the user is prompted twice and a
// mismatch is refused. label is shown in the prompt (e.g. "Drive").
//
// Reading the passphrase from a non-TTY stdin is refused — that
// avoids silently consuming a piped data payload. Scripts use
// ReadPassphraseFile.
func PromptPassphrase(label string, confirm bool, stderr io.Writer) (string, error) {
	return readPassphraseFromTTY(os.Stdin, label, confirm, stderr)
}

// readPassphraseFromTTY is the testable core. It takes the input fd
// rather than reaching for os.Stdin directly so tests can stub it.
func readPassphraseFromTTY(in *os.File, label string, confirm bool, stderr io.Writer) (string, error) {
	fd := int(in.Fd())
	if !term.IsTerminal(fd) {
		return "", errors.New("prompt: stdin is not a terminal; use --passphrase-file for scripted runs")
	}

	first, err := readOne(fd, label+" passphrase: ", stderr)
	if err != nil {
		return "", err
	}
	if first == "" {
		return "", errors.New("prompt: empty passphrase refused")
	}
	if !confirm {
		return first, nil
	}
	second, err := readOne(fd, label+" passphrase (confirm): ", stderr)
	if err != nil {
		return "", err
	}
	if first != second {
		return "", errors.New("prompt: passphrases did not match")
	}
	return first, nil
}

// readOne prints prompt to stderr, reads one no-echo line from fd, and
// terminates the line with a newline (so the cursor lands cleanly).
func readOne(fd int, prompt string, stderr io.Writer) (string, error) {
	fmt.Fprint(stderr, prompt)
	b, err := term.ReadPassword(fd)
	fmt.Fprintln(stderr)
	if err != nil {
		return "", fmt.Errorf("reading passphrase: %w", err)
	}
	return string(b), nil
}
