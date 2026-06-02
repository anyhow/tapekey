//go:build freebsd

// FreeBSD CAM passthrough for SCSI commands.
//
// !! UNTESTED ON HARDWARE as of 2026-05-28. !!
//
// Implementation targets FreeBSD 14.x (CAM_VERSION = 0x18, union
// ccb size 1280 bytes on amd64/arm64). The protocol surface —
// CAMIOCOMMAND ioctl, the union ccb / struct ccb_scsiio layout —
// has been stable across FreeBSD 13/14/15, but this code has never
// been exercised against a real LTO drive on FreeBSD: the project's
// dev box is Linux, the test box is macOS, and no contributor with
// a FreeBSD-attached LTO has reported a passing run yet.
//
// If you hit:
//
//   - ENOTTY from the ioctl: the CAMIOCOMMAND number is wrong for
//     your kernel — sizeof(union ccb) almost certainly differs from
//     the 1280 baked in here. Recompute camIOCommand to match.
//   - EINVAL or "field 'X' out of range": the offsets below are
//     wrong for your kernel's struct layout. The C source is in
//     /usr/include/cam/cam_ccb.h on your system; cross-check
//     offsetof() values for ccb_hdr and ccb_scsiio fields.
//   - Garbage in sense data: same root cause as EINVAL — wrong
//     offsets for csio.sense_data / csio.sense_len.
//
// Please file an issue or PR with your findings so we can pin the
// values for real instead of guessing.
//
// Why not libcam (cgo)? tapekey is CGO-free by policy.
// The relevant userspace surface — CAMIOCOMMAND on /dev/passN — is
// reachable directly via ioctl, so we do that.

package tapekey

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

func init() {
	execSCSI = execSCSICAM
}

const (
	// camVersion is the CAM_VERSION constant from sys/cam/cam.h.
	// Locked at 0x18 since FreeBSD 11; bumped only on incompatible
	// ABI changes (none yet). VERIFY against your kernel.
	camVersion uint32 = 0x18

	// ccbUnionSize is sizeof(union ccb) on FreeBSD 14 64-bit
	// (amd64, arm64). This value is encoded into the CAMIOCOMMAND
	// ioctl number — if it doesn't match your kernel's build, the
	// ioctl number itself will be wrong and the call will fail
	// with ENOTTY (note: not EINVAL — Linux-style ENOTTY).
	// VERIFY: `sysctl -n kern.cam.ccb_size` if your kernel exposes
	// it, or `printf "%zu\n" "$(grep -A2 'union ccb' …)"` from a
	// quick C probe.
	ccbUnionSize = 1280
)

// SCSI passthrough constants (sys/cam/cam.h, sys/cam/scsi/scsi_message.h).
// These are SCSI-spec values, stable across FreeBSD versions.
const (
	xptSCSIIO uint32 = 0x01

	camCDBPointer     uint32 = 0x00000020
	camDirIn          uint32 = 0x00000040
	camDirOut         uint32 = 0x00000080
	camPassErrRecover uint32 = 0x00000100

	camStatusMask uint32 = 0x3f
	camReqCmp     uint32 = 0x01 // request completed without error
	camReqCmpErr  uint32 = 0x02 // request completed WITH error (check scsi_status)
	camScsiStatus uint32 = 0x04 // SCSI bus status non-zero

	msgSimpleQTag uint8 = 0x20
)

// Field offsets within union ccb. Computed for FreeBSD 14 amd64/arm64
// by hand from sys/cam/cam_ccb.h. Marked VERIFY where layout drift
// across releases is plausible.
//
// Layout sketch of struct ccb_hdr (~136 bytes on FreeBSD 14):
//
//	+0   cam_pinfo pinfo            16  (priority u32, generation u32, index int, pad)
//	+16  void *cbfcnp                8
//	+24  xpt_opcode func_code        4
//	+28  u32 status                  4
//	+32  struct cam_path *path       8
//	+40  path_id_t path_id           4  (u32)
//	+44  target_id_t target_id       4  (u32)
//	+48  lun_id_t target_lun         8  (u64)
//	+56  u32 flags                   4
//	+60  u32 xflags                  4
//	+64  ccb_ppriv_area periph_priv 16
//	+80  ccb_spriv_area sim_priv    16
//	+96  ccb_qos_area qos            4
//	+100 (pad)                       4
//	+104 u32 timeout                 4
//	+108 (pad)                       4
//	+112 struct timeval softtimeout 16
//	+128 ... ccb_hdr ends near here
//
// struct ccb_scsiio starts at the same offset as ccb_h (union),
// embeds ccb_hdr at offset 0, then adds its own fields.
const (
	offCCBFuncCode uint32 = 24  // u32 (xpt_opcode)
	offCCBStatus   uint32 = 28  // u32
	offCCBFlags    uint32 = 56  // u32
	offCCBTimeout  uint32 = 104 // u32, ms

	// struct ccb_scsiio members (offsets into the union ccb buffer)
	// VERIFY: these are particularly likely to drift if FreeBSD
	// changes any ccb_hdr trailing field or reorders ccb_scsiio.
	offCSIONextCCB    uint32 = 136 // union ccb *next_ccb (unused by us)
	offCSIOReqMap     uint32 = 144 // u8 *req_map (unused)
	offCSIODataPtr    uint32 = 152 // u8 *data_ptr
	offCSIODxferLen   uint32 = 160 // u32 dxfer_len
	offCSIOSenseData  uint32 = 164 // struct scsi_sense_data [252]u8
	offCSIOSenseLen   uint32 = 416 // u8
	offCSIOCDBLen     uint32 = 417 // u8
	offCSIOSGListCnt  uint32 = 418 // u16
	offCSIOSCSIStatus uint32 = 420 // u8
	offCSIOSenseResid uint32 = 421 // u8
	offCSIOResid      uint32 = 424 // u32
	offCSIOCDBPtr     uint32 = 432 // u8 *cdb_ptr  (start of union cdb_io)
	offCSIOTagAction  uint32 = 460 // u8 tag_action
)

// camIOCommand is the CAMIOCOMMAND ioctl number, equivalent to
// _IOWR(CAM_VERSION, 0x02, union ccb). FreeBSD's _IOWR macro packs:
//
//	bits 31-30: IOC_INOUT       = 0xC0000000
//	bits 29-16: sizeof(arg)     (low 13 bits used)
//	bits 15-8 : group magic     (CAM_VERSION)
//	bits 7-0  : command number  (0x02)
var camIOCommand = uintptr(0xC0000000 |
	((ccbUnionSize & 0x1fff) << 16) |
	((camVersion & 0xff) << 8) |
	0x02)

// execSCSICAM is the FreeBSD scsiExecFn. Opens /dev/passN, builds a
// ccb_scsiio inside a union ccb buffer, sends it via CAMIOCOMMAND,
// and translates the result into an error (or a *SCSIError on
// non-zero SCSI status).
func execSCSICAM(device string, cdb, data []byte, dir scsiDirection) error {
	if device == "" {
		return errors.New("tapekey: device path required (FreeBSD: /dev/passN, not /dev/saN)")
	}
	// O_RDWR matches camcontrol(8). The pass(4) man page says the
	// device opens are reference-counted; we close on return so
	// nothing leaks if a higher-level caller retries.
	f, err := os.OpenFile(device, os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("tapekey: opening %s: %w", device, err)
	}
	defer f.Close()

	// Build the union ccb as a flat byte buffer. The kernel reads
	// fixed offsets into this; we set the SCSIIO subset.
	ccb := make([]byte, ccbUnionSize)

	// ccb_hdr.func_code = XPT_SCSI_IO
	binary.NativeEndian.PutUint32(ccb[offCCBFuncCode:], xptSCSIIO)

	// ccb_hdr.flags = CAM_PASS_ERR_RECOVER | CAM_CDB_POINTER | (CAM_DIR_IN | CAM_DIR_OUT | CAM_DIR_NONE)
	flags := camPassErrRecover | camCDBPointer
	switch dir {
	case dirIn:
		flags |= camDirIn
	case dirOut:
		flags |= camDirOut
	default:
		flags |= camDirIn | camDirOut // CAM_DIR_NONE encoding
	}
	binary.NativeEndian.PutUint32(ccb[offCCBFlags:], flags)

	// ccb_hdr.timeout (ms)
	binary.NativeEndian.PutUint32(ccb[offCCBTimeout:], scsiTimeoutMs)

	// ccb_scsiio fields
	if len(data) > 0 {
		binary.NativeEndian.PutUint64(ccb[offCSIODataPtr:],
			uint64(uintptr(unsafe.Pointer(&data[0]))))
	}
	binary.NativeEndian.PutUint32(ccb[offCSIODxferLen:], uint32(len(data)))
	ccb[offCSIOSenseLen] = 252
	ccb[offCSIOCDBLen] = uint8(len(cdb))
	ccb[offCSIOTagAction] = msgSimpleQTag
	binary.NativeEndian.PutUint64(ccb[offCSIOCDBPtr:],
		uint64(uintptr(unsafe.Pointer(&cdb[0]))))

	// CAMIOCOMMAND ioctl
	r1, _, errno := unix.Syscall(
		unix.SYS_IOCTL,
		f.Fd(),
		camIOCommand,
		uintptr(unsafe.Pointer(&ccb[0])),
	)
	runtime.KeepAlive(cdb)
	runtime.KeepAlive(data)
	runtime.KeepAlive(ccb)
	if errno != 0 {
		if errno == unix.ENOTTY {
			return fmt.Errorf("tapekey: CAMIOCOMMAND not recognized on %s — the camVersion (0x%02x) or ccbUnionSize (%d) baked into pkg/tapekey/sgio_freebsd.go does not match your FreeBSD kernel. See the file's header comment for how to recompute",
				device, camVersion, ccbUnionSize)
		}
		return fmt.Errorf("tapekey: CAMIOCOMMAND on %s: %w", device, errno)
	}
	if r1 != 0 {
		return fmt.Errorf("tapekey: CAMIOCOMMAND returned %d on %s", r1, device)
	}

	// Parse ccb_h.status and csio.scsi_status
	status := binary.NativeEndian.Uint32(ccb[offCCBStatus:]) & camStatusMask
	scsiStatus := ccb[offCSIOSCSIStatus]
	if status == camReqCmp && scsiStatus == 0 {
		return nil
	}
	// On any error path, copy out the sense buffer for diagnosis.
	if scsiStatus != 0 {
		senseLen := int(ccb[offCSIOSenseLen]) - int(ccb[offCSIOSenseResid])
		if senseLen < 0 {
			senseLen = 0
		}
		if senseLen > 252 {
			senseLen = 252
		}
		sense := ccb[offCSIOSenseData : offCSIOSenseData+uint32(senseLen)]
		return parseSense(sense)
	}
	return fmt.Errorf("tapekey: CAM request failed on %s (ccb_h.status=0x%x, scsi_status=0x%x)",
		device, status, scsiStatus)
}
