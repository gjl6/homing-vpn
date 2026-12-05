//go:build windows

package app

import (
	"errors"
	"fmt"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	user32               = syscall.NewLazyDLL("user32.dll")
	procFindWindowW      = user32.NewProc("FindWindowW")
	procShowWindow       = user32.NewProc("ShowWindow")
	procSetForegroundWin = user32.NewProc("SetForegroundWindow")
	procIsIconic         = user32.NewProc("IsIconic")
)

const (
	swRestore = 9
)

// AcquireSingleInstance 用命名互斥体保证单实例。
// 返回 release 用于退出时释放；already=true 表示已有实例在运行。
func AcquireSingleInstance(name string) (release func(), already bool, err error) {
	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, false, err
	}
	h, err := windows.CreateMutex(nil, false, namePtr)
	if err != nil {
		if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			if h != 0 {
				_ = windows.CloseHandle(h)
			}
			return nil, true, nil
		}
		return nil, false, fmt.Errorf("创建单实例互斥体失败: %w", err)
	}
	return func() { _ = windows.CloseHandle(h) }, false, nil
}

// ActivateExistingWindow 尝试把已运行实例的主窗口拉到前台。
// 返回 false 表示没找到窗口（可能已最小化到托盘，需要提示用户）。
func ActivateExistingWindow(title string) bool {
	titlePtr, err := windows.UTF16PtrFromString(title)
	if err != nil {
		return false
	}
	hwnd, _, _ := procFindWindowW.Call(0, uintptr(unsafe.Pointer(titlePtr)))
	if hwnd == 0 {
		return false
	}
	iconic, _, _ := procIsIconic.Call(hwnd)
	if iconic != 0 {
		_, _, _ = procShowWindow.Call(hwnd, swRestore)
	}
	_, _, _ = procSetForegroundWin.Call(hwnd)
	return true
}
