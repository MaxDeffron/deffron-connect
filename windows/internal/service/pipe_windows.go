package service

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// FILE_GENERIC_WRITE would also grant FILE_CREATE_PIPE_INSTANCE. Only
// LocalSystem can create server ends of the protected local pipe.
const pipeClientAccess = windows.FILE_READ_DATA | windows.FILE_WRITE_DATA | windows.FILE_READ_ATTRIBUTES | windows.SYNCHRONIZE

func pipeDescriptor(owner string) (*windows.SECURITY_DESCRIPTOR, error) {
	sid, err := windows.StringToSid(owner)
	if err != nil || sid.String() != owner {
		return nil, errors.New("неверный SID владельца службы")
	}
	return windows.SecurityDescriptorFromString(fmt.Sprintf("D:P(A;;GA;;;SY)(A;;0x%x;;;%s)", pipeClientAccess, owner))
}

func createPipe(name string, sd *windows.SECURITY_DESCRIPTOR, first bool) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	flags := uint32(windows.PIPE_ACCESS_DUPLEX)
	if first {
		flags |= windows.FILE_FLAG_FIRST_PIPE_INSTANCE
	}
	return windows.CreateNamedPipe(p, flags, windows.PIPE_REJECT_REMOTE_CLIENTS, 16, 64<<10, 64<<10, 0, &sa)
}

func openPipe(ctx context.Context, name string, wantPID uint32) (*os.File, error) {
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		h, err := windows.CreateFile(p, pipeClientAccess, 0, nil, windows.OPEN_EXISTING,
			windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
		if errors.Is(err, windows.ERROR_PIPE_BUSY) {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(20 * time.Millisecond):
				continue
			}
		}
		if err != nil {
			return nil, err
		}
		var pid uint32
		if windows.GetNamedPipeServerProcessId(h, &pid) != nil || pid == 0 || pid != wantPID {
			windows.CloseHandle(h)
			return nil, errors.New("владелец канала не совпадает со службой")
		}
		return os.NewFile(uintptr(h), name), nil
	}
}

// Always create the next instance while the previous handle still exists.
// This preserves the pipe DACL between requests, including idle periods.
func (d *Daemon) listen() error {
	sd, err := pipeDescriptor(d.owner)
	if err != nil {
		return err
	}
	return d.listenOn(servicePipe, sd)
}

func (d *Daemon) listenOn(name string, sd *windows.SECURITY_DESCRIPTOR) error {
	h, err := createPipe(name, sd, true)
	if err != nil {
		return err
	}
	go func() {
		defer d.requestQuit()
		slots := make(chan struct{}, 8)
		for {
			connected := h
			cancelled := make(chan struct{})
			stop := context.AfterFunc(d.ctx, func() {
				_ = windows.CancelIoEx(connected, nil)
				close(cancelled)
			})
			err := windows.ConnectNamedPipe(connected, nil)
			if !stop() {
				<-cancelled
			}
			if d.ctx.Err() != nil || (err != nil && err != windows.ERROR_PIPE_CONNECTED && err != windows.ERROR_NO_DATA) {
				windows.CloseHandle(connected)
				return
			}
			h, err = createPipe(name, sd, false)
			if err != nil {
				windows.CloseHandle(connected)
				return
			}
			slots <- struct{}{}
			go func() {
				defer func() { <-slots }()
				d.serve(os.NewFile(uintptr(connected), name))
			}()
		}
	}()
	return nil
}
