package tun

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"unsafe"
)

const (
	cloneDevPath = "/dev/net/tun"
	ifNameSize   = 16
	iffTun       = 0x0001
	iffNoPi      = 0x1000
)

type ifReq struct {
	name  [ifNameSize]byte
	flags uint16
	_     [22]byte
}

type Interface struct {
	file *os.File
	name string
}

func New(name string) (*Interface, error) {
	if len(name) == 0 {
		return nil, errors.New("tun name cannot be empty")
	}
	if len(name) >= ifNameSize {
		return nil, fmt.Errorf("tun name too long: max %d bytes", ifNameSize-1)
	}

	f, err := os.OpenFile(cloneDevPath, os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("open tun device: %w", err)
	}

	req := ifReq{flags: iffTun | iffNoPi}
	copy(req.name[:], name)

	_, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		f.Fd(),
		uintptr(syscall.TUNSETIFF),
		uintptr(unsafe.Pointer(&req)),
	)
	if errno != 0 {
		f.Close()
		return nil, fmt.Errorf("ioctl TUNSETIFF: %w", errno)
	}

	ifaceName := nullTerminated(req.name[:])
	return &Interface{file: f, name: ifaceName}, nil
}

func (t *Interface) Configure(localIP, peerIP string, mtu int) error {
	cmds := [][]string{
		{"ip", "link", "set", "dev", t.name, "mtu", fmt.Sprintf("%d", mtu)},
		{"ip", "addr", "add", localIP + "/30", "peer", peerIP, "dev", t.name},
		{"ip", "link", "set", "dev", t.name, "up"},
	}
	for _, args := range cmds {
		if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			return fmt.Errorf("cmd %v: %s: %w", args, out, err)
		}
	}
	return nil
}

func (t *Interface) Read(buf []byte) (int, error) {
	return t.file.Read(buf)
}

func (t *Interface) Write(buf []byte) (int, error) {
	return t.file.Write(buf)
}

func (t *Interface) Close() error {
	return t.file.Close()
}

func (t *Interface) Name() string {
	return t.name
}

func nullTerminated(b []byte) string {
	for i, v := range b {
		if v == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}
