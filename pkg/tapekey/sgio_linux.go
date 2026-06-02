//go:build linux

package tapekey

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// sgIOIoctl is the SG_IO ioctl request number from <scsi/sg.h>.
// Stable since the SG driver landed in the kernel; safe to hardcode
// rather than pulling cgo headers.
const sgIOIoctl = 0x2285

const (
	sgDxferNone    = -1
	sgDxferToDev   = -2
	sgDxferFromDev = -3
	sgInterfaceID  = int32('S')
)

// sgIOHdr mirrors struct sg_io_hdr on 64-bit Linux. The layout is
// stable across kernel versions; field order matches <scsi/sg.h>.
// Pointer fields are uintptr because that's how the kernel reads
// them — actual Go pointers are converted via unsafe.Pointer right
// before the syscall.
type sgIOHdr struct {
	InterfaceID    int32
	DxferDirection int32
	CmdLen         uint8
	MxSbLen        uint8
	IovecCount     uint16
	DxferLen       uint32
	Dxferp         uintptr
	Cmdp           uintptr
	Sbp            uintptr
	Timeout        uint32
	Flags          uint32
	PackID         int32
	_pad           uint32 // align UsrPtr to 8 bytes on amd64/arm64
	UsrPtr         uintptr
	Status         uint8
	MaskedStatus   uint8
	MsgStatus      uint8
	SbLenWr        uint8
	HostStatus     uint16
	DriverStatus   uint16
	Resid          int32
	Duration       uint32
	Info           uint32
}

func init() {
	execSCSI = execSCSIReal
}

// execSCSIReal runs one SCSI passthrough command against device. cdb
// carries the SCSI command; data is the transfer buffer (in for
// from-device, out for to-device); dir indicates the direction.
//
// On a non-zero SCSI status the returned error is a *SCSIError with
// parsed sense data. On any other failure (open, ioctl, host
// adapter problem) a regular error is returned.
func execSCSIReal(device string, cdb, data []byte, dir scsiDirection) error {
	if device == "" {
		return errors.New("tapekey: device path required")
	}
	// O_RDONLY + O_NONBLOCK matches stenc's open flags. SG_IO needs
	// only read access on the device; non-blocking open avoids the
	// long media-load wait some drives impose on /dev/sgN when no
	// tape is loaded.
	f, err := os.OpenFile(device, os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return fmt.Errorf("tapekey: opening %s: %w", device, err)
	}
	defer f.Close()

	var sense [252]byte // sense_data::maximum_size per SPC-5
	hdr := sgIOHdr{
		InterfaceID: sgInterfaceID,
		CmdLen:      uint8(len(cdb)),
		MxSbLen:     uint8(len(sense)),
		DxferLen:    uint32(len(data)),
		Cmdp:        uintptr(unsafe.Pointer(&cdb[0])),
		Sbp:         uintptr(unsafe.Pointer(&sense[0])),
		Timeout:     scsiTimeoutMs,
	}
	switch dir {
	case dirIn:
		hdr.DxferDirection = sgDxferFromDev
	case dirOut:
		hdr.DxferDirection = sgDxferToDev
	default:
		hdr.DxferDirection = sgDxferNone
	}
	if len(data) > 0 {
		hdr.Dxferp = uintptr(unsafe.Pointer(&data[0]))
	}

	// KeepAlive pins the backing arrays for the duration of the
	// syscall so Go's GC doesn't move them while the kernel walks
	// the uintptr values. The syscall itself is synchronous, so this
	// is sufficient — the kernel will not retain the pointers after
	// return.
	r1, _, errno := unix.Syscall(
		unix.SYS_IOCTL,
		f.Fd(),
		sgIOIoctl,
		uintptr(unsafe.Pointer(&hdr)),
	)
	runtime.KeepAlive(cdb)
	runtime.KeepAlive(data)
	runtime.KeepAlive(&sense)
	if errno != 0 {
		return fmt.Errorf("tapekey: SG_IO ioctl on %s: %w", device, errno)
	}
	if r1 != 0 {
		// SG_IO returns 0 on success; non-zero is a generic ioctl
		// failure (unexpected; ioctl errors usually come back via
		// errno above).
		return fmt.Errorf("tapekey: SG_IO returned %d on %s", r1, device)
	}
	if hdr.HostStatus != 0 {
		return fmt.Errorf("tapekey: SCSI host adapter error 0x%04x on %s", hdr.HostStatus, device)
	}
	if hdr.DriverStatus != 0 {
		// driver_status low 4 bits is the result code; 0x08 ("sense
		// data valid") is benign when paired with a non-zero scsi
		// status, which we handle below.
		if hdr.DriverStatus&0x0f != 0x08 {
			return fmt.Errorf("tapekey: SCSI driver error 0x%04x on %s", hdr.DriverStatus, device)
		}
	}
	if hdr.Status != 0 {
		return parseSense(sense[:hdr.SbLenWr])
	}
	return nil
}
