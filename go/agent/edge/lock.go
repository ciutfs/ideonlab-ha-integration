package edge

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

// LockState prevents two processes from sharing a writable tunnel identity.
// Keep the lock file in place: unlinking it would allow locking another inode.
func LockState(dir string) (*os.File, error) {
	if err := Prepare(dir); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, "agent.lock"), os.O_CREATE|os.O_RDWR, secretMode)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, errors.New("edge: state directory is already in use")
	}
	return f, nil
}
