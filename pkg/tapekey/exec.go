package tapekey

// scsiDirection annotates an SCSI passthrough call as
// device-to-host (dirIn) or host-to-device (dirOut). Internal to the
// package; the seam keeps platform-specific files thin.
type scsiDirection int

const (
	dirIn  scsiDirection = 1
	dirOut scsiDirection = 2
)

// scsiExecFn is the package's SCSI passthrough seam. Tests override
// it with a fake executor; platform files set it in init() to the
// real implementation (SG_IO on Linux, CAMIOCOMMAND on FreeBSD).
type scsiExecFn func(device string, cdb, data []byte, dir scsiDirection) error

// execSCSI defaults to "unsupported" so the package always
// compiles. Each supported platform's init() reassigns it.
var execSCSI scsiExecFn = execSCSIDefault

func execSCSIDefault(device string, cdb, data []byte, dir scsiDirection) error {
	return ErrUnsupported
}
