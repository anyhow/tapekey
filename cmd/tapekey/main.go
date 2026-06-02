// Command tapekey loads and clears AES-256 hardware encryption keys
// on LTO-4 and later tape drives via the SCSI Security Protocol.
//
// Two key sources are supported: a passphrase that derives the drive
// key via Argon2id (1 GiB memory, t=4, p=4, fixed v1 salt), or a raw
// 256-bit AES key read from a hex file in the standard stenc / IBM
// ITDT shape. Either way the bytes go to the drive via SCSI SPOUT.
// After load, every read and write on the drive — by any tool — is
// transparently encrypted/decrypted at line rate until the key is
// cleared or the drive is power-cycled.
//
// Two offline helpers round out the workflow: `generate` mints a
// fresh random 256-bit key to a hex file, and `derive` prints the raw
// key a passphrase would produce — the bridge that lets a passphrase
// user hand a tape to stenc, IBM ITDT, or any other tool that wants a
// raw key.
//
// Linux (/dev/sgN) and FreeBSD (/dev/passN). macOS has no SCSI
// passthrough. Loading and clearing keys needs privilege to open the
// drive node; generate and derive touch no hardware and need none.
//
// https://github.com/anyhow/tapekey — pairs with the wider opentome
// project but stands on its own: pass the same passphrase to a
// different host running tapekey and the same key derives, so the
// tape reads back.
package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"

	"github.com/anyhow/tapekey/internal/prompt"
	"github.com/anyhow/tapekey/pkg/tapekey"
)

const rootUsage = `tapekey — passphrase-driven SCSI hardware encryption for LTO-4+ tape drives

Usage:
  tapekey <command> [flags] [device]

Commands:
  load       Load an encryption key onto the drive (passphrase or --key-file)
  clear      Clear the key; the drive returns to plaintext I/O
  status     Show the drive's current encryption status and capabilities
  generate   Generate a fresh random 256-bit key as a hex key file
  derive     Print the raw key a passphrase derives (no hardware touched)

Run "tapekey <command> -h" for a command's flags.

<device> is the SCSI generic node, e.g. /dev/sg2 (on Linux, lsscsi -g lists
them). Linux and FreeBSD only; loading and clearing keys needs permission to
open the device node. generate and derive touch no hardware.

Recovery contract: the same passphrase always derives the same key, on every
host, forever. Store the passphrase and you can read the tape years later.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, rootUsage)
		os.Exit(2)
	}

	var err error
	switch cmd := os.Args[1]; cmd {
	case "load":
		err = runLoad(os.Args[2:])
	case "clear":
		err = runClear(os.Args[2:])
	case "status":
		err = runStatus(os.Args[2:])
	case "generate":
		err = runGenerate(os.Args[2:])
	case "derive":
		err = runDerive(os.Args[2:])
	case "help", "-h", "--help":
		fmt.Print(rootUsage)
	default:
		fmt.Fprintf(os.Stderr, "tapekey: unknown command %q\n\n", cmd)
		fmt.Fprint(os.Stderr, rootUsage)
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1)
	}
}

// newFlagSet builds a subcommand flag set whose -h / usage prints the
// supplied help text followed by the flag defaults.
func newFlagSet(name, help string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	fs.Usage = func() {
		fmt.Fprint(os.Stderr, help)
		fmt.Fprintln(os.Stderr, "\nFlags:")
		fs.PrintDefaults()
	}
	return fs
}

// device returns the single positional <device> argument, erroring if
// the count is wrong so each command gives the same clear message.
func device(fs *flag.FlagSet) (string, error) {
	switch fs.NArg() {
	case 1:
		return fs.Arg(0), nil
	case 0:
		return "", errors.New("missing <device> argument (e.g. /dev/sg2)")
	default:
		return "", fmt.Errorf("expected a single <device>, got %d arguments", fs.NArg())
	}
}

func ensurePlatform() error {
	switch runtime.GOOS {
	case "linux", "freebsd":
		return nil
	}
	return fmt.Errorf("tapekey requires Linux (/dev/sgN) or FreeBSD (/dev/passN); macOS has no SCSI passthrough")
}

func runLoad(args []string) error {
	fs := newFlagSet("load", `Usage: tapekey load [flags] <device>

Load a 256-bit AES key onto the drive via SCSI SPOUT. Afterwards every read and
write on the drive is transparently encrypted/decrypted at line rate.

The key comes from a passphrase (TTY prompt, or --passphrase-file) run through
Argon2id, or from --key-file (a raw key in stenc / IBM ITDT hex shape, including
one written by "tapekey generate" or "tapekey derive"). The two sources are
mutually exclusive. <device> is the SCSI generic node, e.g. /dev/sg2.`)
	var (
		passphraseFile string
		keyFile        string
		descriptor     string
		ckod           bool
	)
	fs.StringVar(&passphraseFile, "passphrase-file", "", "read the passphrase from this file instead of prompting on the terminal")
	fs.StringVar(&keyFile, "key-file", "", "load a raw 256-bit key from this hex file (stenc/ITDT shape; '-' reads stdin)")
	fs.StringVar(&descriptor, "descriptor", "", "human-readable label stored alongside the key as U-KAD (drive-bounded, usually 32 bytes)")
	fs.BoolVar(&ckod, "clear-on-demount", false, "have the drive forget the key the moment a tape is ejected (CKOD)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if keyFile != "" && passphraseFile != "" {
		return errors.New("--key-file and --passphrase-file are mutually exclusive: pick one source of key material")
	}
	dev, err := device(fs)
	if err != nil {
		return err
	}
	if err := ensurePlatform(); err != nil {
		return err
	}

	var key []byte
	if keyFile != "" {
		key, err = tapekey.ReadKeyFile(keyFile)
		if err != nil {
			return fmt.Errorf("--key-file: %w", err)
		}
		src := keyFile
		if src == "-" {
			src = "stdin"
		}
		fmt.Printf("Loaded 256-bit raw key from %s (no KDF; bypassing Argon2id).\n", src)
	} else {
		pw, perr := readPassphrase(passphraseFile, true)
		if perr != nil {
			return perr
		}
		fmt.Println("Deriving drive key with Argon2id (1 GiB, t=4, p=4); this takes a few seconds...")
		key, err = tapekey.DeriveKeyV1(pw)
		if err != nil {
			return err
		}
	}

	fmt.Printf("Loading key onto %s...\n", dev)
	if err := tapekey.Load(dev, key, tapekey.LoadOptions{
		KeyDescriptor:  descriptor,
		ClearOnDemount: ckod,
	}); err != nil {
		return wrap(err, dev)
	}
	fmt.Printf("Key loaded. Subsequent reads and writes on %s are transparently encrypted.\n", dev)
	return nil
}

func runClear(args []string) error {
	fs := newFlagSet("clear", `Usage: tapekey clear <device>

Switch the drive back to plaintext reads and writes. Idempotent — safe to run
when no key is loaded.`)
	if err := fs.Parse(args); err != nil {
		return err
	}
	dev, err := device(fs)
	if err != nil {
		return err
	}
	if err := ensurePlatform(); err != nil {
		return err
	}
	if err := tapekey.Clear(dev); err != nil {
		return wrap(err, dev)
	}
	fmt.Printf("Key cleared on %s.\n", dev)
	return nil
}

func runStatus(args []string) error {
	fs := newFlagSet("status", `Usage: tapekey status <device>

Show the drive's current encryption mode and the algorithms it supports.`)
	if err := fs.Parse(args); err != nil {
		return err
	}
	dev, err := device(fs)
	if err != nil {
		return err
	}
	if err := ensurePlatform(); err != nil {
		return err
	}

	st, err := tapekey.ReadStatus(dev)
	if err != nil {
		return wrap(err, dev)
	}
	caps, err := tapekey.Capabilities(dev)
	if err != nil {
		return wrap(err, dev)
	}

	fmt.Printf("Status for %s\n", dev)
	fmt.Printf("  Encryption mode:        %s\n", st.EncryptionMode)
	fmt.Printf("  Decryption mode:        %s\n", st.DecryptionMode)
	fmt.Printf("  Algorithm index:        %d\n", st.AlgorithmIndex)
	fmt.Printf("  Key instance counter:   %d\n", st.KeyInstanceCounter)
	if st.KeyDescriptor != "" {
		fmt.Printf("  Key descriptor (U-KAD): %q\n", st.KeyDescriptor)
	}
	fmt.Println("Supported algorithms:")
	for _, a := range caps {
		fmt.Printf("  index=%d  key=%d bytes  max U-KAD=%d  encrypt=%t  decrypt=%t  algo-code=0x%08x\n",
			a.Index, a.KeyLengthBytes, a.MaxUKADLengthBytes,
			a.EncryptCapable, a.DecryptCapable, a.SecurityAlgorithmCode)
	}
	return nil
}

func runGenerate(args []string) error {
	fs := newFlagSet("generate", `Usage: tapekey generate [flags]

Mint a cryptographically random 256-bit AES key and emit it in the standard
stenc / IBM ITDT hex shape (64 hex chars). Touches no hardware.

With no --output the hex goes to stdout, so it can be piped into a load:

    tapekey generate | tapekey load --key-file=- /dev/sg2

With --output PATH it is written to that file (mode 0600). Store it safely:
unlike a passphrase, a lost random key cannot be re-derived.`)
	var (
		output string
		force  bool
	)
	fs.StringVar(&output, "output", "", "write the hex key to this file (mode 0600); empty or '-' writes to stdout")
	fs.StringVar(&output, "o", "", "shorthand for --output")
	fs.BoolVar(&force, "force", false, "overwrite --output if it already exists")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("generate takes no positional arguments, got %d", fs.NArg())
	}

	key := make([]byte, tapekey.KDFV1KeyLength)
	if _, err := rand.Read(key); err != nil {
		return fmt.Errorf("generating random key: %w", err)
	}
	return writeHexKey(os.Stdout, os.Stderr, key, output, force)
}

func runDerive(args []string) error {
	fs := newFlagSet("derive", `Usage: tapekey derive [flags]

Run a passphrase through the tapekey KDF (Argon2id, fixed v1 parameters) and
print the resulting 256-bit key as hex — without touching any drive.

This bridges the passphrase workflow to tools that only accept a raw key:
derive once, then hand the hex to stenc / IBM ITDT / a backup application and
they will read a tape that "tapekey load <passphrase>" wrote.

    tapekey derive --output drive.key
    stenc -f /dev/nst0 -e on -k drive.key`)
	var (
		passphraseFile string
		output         string
		force          bool
	)
	fs.StringVar(&passphraseFile, "passphrase-file", "", "read the passphrase from this file instead of prompting on the terminal")
	fs.StringVar(&output, "output", "", "write the hex key to this file (mode 0600); empty or '-' writes to stdout")
	fs.StringVar(&output, "o", "", "shorthand for --output")
	fs.BoolVar(&force, "force", false, "overwrite --output if it already exists")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("derive takes no positional arguments, got %d", fs.NArg())
	}

	pw, err := readPassphrase(passphraseFile, false)
	if err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "Deriving key with Argon2id (1 GiB, t=4, p=4); this takes a few seconds...")
	key, err := tapekey.DeriveKeyV1(pw)
	if err != nil {
		return err
	}
	return writeHexKey(os.Stdout, os.Stderr, key, output, force)
}

// writeHexKey emits key as 64 hex chars. With no path (or "-") it goes
// to out (stdout) so the key can be piped; with a path it is written
// with mode 0600 and a status line is printed to errOut. An existing
// file is refused unless force, so a stray run never clobbers a key.
func writeHexKey(out, errOut io.Writer, key []byte, path string, force bool) error {
	enc := hex.EncodeToString(key)
	if path == "" || path == "-" {
		fmt.Fprintln(out, enc)
		return nil
	}
	if !force {
		if _, err := os.Stat(path); err == nil {
			return fmt.Errorf("%s already exists; pass --force to overwrite", path)
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("checking %s: %w", path, err)
		}
	}
	if err := os.WriteFile(path, []byte(enc+"\n"), 0o600); err != nil {
		return fmt.Errorf("writing key file %s: %w", path, err)
	}
	fmt.Fprintf(errOut, "Wrote 256-bit key to %s (mode 0600). Load it with: tapekey load --key-file %s <device>\n", path, path)
	return nil
}

// readPassphrase pulls the passphrase from --passphrase-file when set,
// or prompts on the TTY otherwise. confirm asks twice (used when the
// passphrase will key a drive); derive passes confirm=false since the
// output is shown and re-derivation is free.
func readPassphrase(file string, confirm bool) (string, error) {
	if file != "" {
		return prompt.ReadPassphraseFile(file, os.Stderr)
	}
	return prompt.PromptPassphrase("Drive", confirm, os.Stderr)
}

// wrap turns a tapekey error into a user-facing message. The package
// already names the device in its error chain; this layer surfaces the
// common sense conditions ahead of the raw SCSI text so users see "no
// tape loaded" before "key=0x2 asc=0x3a ascq=0x00".
func wrap(err error, device string) error {
	switch {
	case errors.Is(err, tapekey.ErrNotReady):
		return fmt.Errorf("%s: drive reports not ready — load a tape and try again", device)
	case errors.Is(err, tapekey.ErrDataProtect):
		return fmt.Errorf("%s: drive in read-only mode (write-protect tab?): %w", device, err)
	case errors.Is(err, tapekey.ErrIllegalRequest):
		return fmt.Errorf("%s: drive rejected the command (does this drive support hardware encryption?): %w", device, err)
	case errors.Is(err, tapekey.ErrUnsupported):
		return fmt.Errorf("%s: %w", device, err)
	}
	return err
}
