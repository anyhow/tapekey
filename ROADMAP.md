# Roadmap

tapekey is pre-1.0. The library API (`Capabilities`, `ReadStatus`, `Load`,
`Clear`, `DeriveKeyV1`) is intended to be stable, but anything may still change
before `v1.0.0`.

## Next (v0.x)

- **Drive discovery — `tapekey list`.** Enumerate the tape drives on the machine
  and print, for each, its SCSI generic node (`/dev/sgN` on Linux, `/dev/passN`
  on FreeBSD), vendor/model, and whether it advertises hardware encryption — so
  users no longer have to hunt for the device path with `lsscsi -g` by hand.
  (opentome already does this internally via its `internal/tape` package;
  tapekey would grow its own minimal, dependency-free version that fits the
  three-x/ dependency budget.)

## Later

- **FreeBSD hardware validation.** The CAM passthrough path (`sgio_freebsd.go`)
  compiles and mirrors `camcontrol(8)` but has never run against a real
  FreeBSD/LTO rig. Validate the `union ccb` ABI assumptions on hardware and lift
  the "UNTESTED" caveat in the README and source header.

## Nice to have

- Shell completion (the auto-generated completion command went away when the CLI
  moved off cobra to the stdlib `flag` package).
- A `tapekey(1)` man page.

Contributions and hardware test reports are welcome.
