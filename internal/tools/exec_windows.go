//go:build windows

package tools

import (
	"context"
	"os/exec"
	"sync"
	"syscall"
	"unsafe"
)

const (
	jobObjectExtendedLimitInfoClass = 9
	jobObjectLimitKillOnJobClose    = 0x00002000
	processSetQuota                 = 0x0100
	processTerminate                = 0x0001
)

type jobObjectBasicLimitInformation struct {
	PerProcessUserTimeLimit int64
	PerJobUserTimeLimit     int64
	LimitFlags              uint32
	MinimumWorkingSetSize   uintptr
	MaximumWorkingSetSize   uintptr
	ActiveProcessLimit      uint32
	Affinity                uintptr
	PriorityClass           uint32
	SchedulingClass         uint32
}

type ioCounters struct {
	ReadOperationCount  uint64
	WriteOperationCount uint64
	OtherOperationCount uint64
	ReadTransferCount   uint64
	WriteTransferCount  uint64
	OtherTransferCount  uint64
}

type jobObjectExtendedLimitInformation struct {
	BasicLimitInformation jobObjectBasicLimitInformation
	IoInfo                ioCounters
	ProcessMemoryLimit    uintptr
	JobMemoryLimit        uintptr
	PeakProcessMemoryUsed uintptr
	PeakJobMemoryUsed     uintptr
}

var (
	modKernel32              = syscall.NewLazyDLL("kernel32.dll")
	procCreateJobObjectW     = modKernel32.NewProc("CreateJobObjectW")
	procSetInfoJobObject     = modKernel32.NewProc("SetInformationJobObject")
	procAssignProcessToJob   = modKernel32.NewProc("AssignProcessToJobObject")
	procTerminateJobObject   = modKernel32.NewProc("TerminateJobObject")
)

func createKillOnCloseJob() (syscall.Handle, error) {
	r1, _, err := procCreateJobObjectW.Call(0, 0)
	if r1 == 0 {
		return 0, err
	}
	job := syscall.Handle(r1)

	var info jobObjectExtendedLimitInformation
	info.BasicLimitInformation.LimitFlags = jobObjectLimitKillOnJobClose
	r2, _, err2 := procSetInfoJobObject.Call(
		uintptr(job),
		uintptr(jobObjectExtendedLimitInfoClass),
		uintptr(unsafe.Pointer(&info)),
		unsafe.Sizeof(info),
	)
	if r2 == 0 {
		_ = syscall.CloseHandle(job)
		return 0, err2
	}
	return job, nil
}

func assignPIDToJob(job syscall.Handle, pid int) error {
	if job == 0 || pid <= 0 {
		return nil
	}
	procHandle, err := syscall.OpenProcess(processSetQuota|processTerminate, false, uint32(pid))
	if err != nil {
		return err
	}
	defer syscall.CloseHandle(procHandle)

	r1, _, callErr := procAssignProcessToJob.Call(uintptr(job), uintptr(procHandle))
	if r1 == 0 {
		return callErr
	}
	return nil
}

func runCommandWithProcessTreeCleanup(ctx context.Context, cmd *exec.Cmd) error {
	job, jobErr := createKillOnCloseJob()
	if jobErr != nil {
		job = 0
	}

	var (
		mu       sync.Mutex
		closed   bool
		assigned bool
	)

	terminateAll := func() {
		mu.Lock()
		h := job
		isClosed := closed
		mu.Unlock()
		if h != 0 && !isClosed {
			_, _, _ = procTerminateJobObject.Call(uintptr(h), 1)
		}
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
	}

	cmd.Cancel = func() error {
		terminateAll()
		return nil
	}

	defer func() {
		mu.Lock()
		h := job
		wasAssigned := assigned
		closed = true
		job = 0
		mu.Unlock()
		if h != 0 {
			if wasAssigned && ctx.Err() != nil {
				_, _, _ = procTerminateJobObject.Call(uintptr(h), 1)
			}
			_ = syscall.CloseHandle(h)
		}
	}()

	if err := cmd.Start(); err != nil {
		return err
	}

	if job != 0 && cmd.Process != nil {
		if err := assignPIDToJob(job, cmd.Process.Pid); err == nil {
			mu.Lock()
			assigned = true
			mu.Unlock()
		}
		// Handle race where context expired before AssignProcessToJobObject completed.
		if ctx.Err() != nil {
			terminateAll()
		}
	}

	return cmd.Wait()
}
