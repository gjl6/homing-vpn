//go:build windows

package app

import (
	"fmt"
	"runtime"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Windows 消息常量。
const (
	wmDestroy         = 0x0002
	wmClose           = 0x0010
	wmQueryEndSession = 0x0011
	wmEndSession      = 0x0016
)

var (
	kernel32             = syscall.NewLazyDLL("kernel32.dll")
	procGetModuleHandleW = kernel32.NewProc("GetModuleHandleW")
	procDefWindowProcW   = user32.NewProc("DefWindowProcW")
	procRegisterClassExW = user32.NewProc("RegisterClassExW")
	procCreateWindowExW  = user32.NewProc("CreateWindowExW")
	procDestroyWindow    = user32.NewProc("DestroyWindow")
	procGetMessageW      = user32.NewProc("GetMessageW")
	procTranslateMessage = user32.NewProc("TranslateMessage")
	procDispatchMessageW = user32.NewProc("DispatchMessageW")
	procPostQuitMessage  = user32.NewProc("PostQuitMessage")
	procPostMessageW     = user32.NewProc("PostMessageW")
)

// wndClassExW 是 WNDCLASSEXW 结构。
type wndClassExW struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     windows.Handle
	hIcon         windows.Handle
	hCursor       windows.Handle
	hbrBackground windows.Handle
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       windows.Handle
}

// msgT 是 MSG 结构。
type msgT struct {
	hwnd    windows.HWND
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      struct{ x, y int32 }
}

// sessionEndHook 是一个隐藏的顶层窗口：Windows 关机 / 注销 / 重启时会广播
// WM_QUERYENDSESSION / WM_ENDSESSION，借此同步执行隧道清理。
type sessionEndHook struct {
	mu   sync.Mutex
	hwnd uintptr
	quit chan struct{}
}

// InstallSessionEndHook 安装关机 / 注销清理钩子；失败不影响正常使用
// （隧道清理还有「正常退出」与「下次启动 CleanupStale」两条兜底）。
func InstallSessionEndHook(onEnd func()) (*sessionEndHook, error) {
	h := &sessionEndHook{quit: make(chan struct{})}
	ready := make(chan error, 1)

	// 必须在同一个 OS 线程里创建窗口并跑消息循环。
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		var once sync.Once
		fire := func() {
			once.Do(func() {
				defer func() { _ = recover() }()
				onEnd()
			})
		}
		wndProc := windows.NewCallback(func(hwnd, msg, wparam, lparam uintptr) uintptr {
			switch msg {
			case wmQueryEndSession:
				// 返回 1 表示允许系统关闭本程序；这里同步清理网络，尽量不阻塞关机。
				fire()
				return 1
			case wmEndSession:
				if wparam != 0 {
					fire()
				}
				return 0
			case wmClose:
				_, _, _ = procDestroyWindow.Call(hwnd)
				return 0
			case wmDestroy:
				_, _, _ = procPostQuitMessage.Call(0)
				return 0
			}
			r, _, _ := procDefWindowProcW.Call(hwnd, msg, wparam, lparam)
			return r
		})

		hInst, _, _ := procGetModuleHandleW.Call(0)
		className, _ := windows.UTF16PtrFromString("HomingSessionEndHook")
		title, _ := windows.UTF16PtrFromString("HomingSessionEndHook")
		wc := wndClassExW{
			lpfnWndProc:   wndProc,
			hInstance:     windows.Handle(hInst),
			lpszClassName: className,
		}
		wc.cbSize = uint32(unsafe.Sizeof(wc))
		atom, _, regErr := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))
		if atom == 0 {
			ready <- fmt.Errorf("RegisterClassExW 失败: %v", regErr)
			return
		}
		hwnd, _, cwErr := procCreateWindowExW.Call(
			0,
			uintptr(unsafe.Pointer(className)),
			uintptr(unsafe.Pointer(title)),
			0x80000000, // WS_POPUP（不显示，但仍是顶层窗口，能收到关机广播）
			0, 0, 0, 0,
			0, 0, hInst, 0,
		)
		if hwnd == 0 {
			ready <- fmt.Errorf("CreateWindowExW 失败: %v", cwErr)
			return
		}
		h.mu.Lock()
		h.hwnd = hwnd
		h.mu.Unlock()
		ready <- nil

		var msg msgT
		for {
			r, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
			if int32(r) <= 0 {
				close(h.quit)
				return
			}
			_, _, _ = procTranslateMessage.Call(uintptr(unsafe.Pointer(&msg)))
			_, _, _ = procDispatchMessageW.Call(uintptr(unsafe.Pointer(&msg)))
		}
	}()

	if err := <-ready; err != nil {
		return nil, err
	}
	return h, nil
}

// Close 销毁隐藏窗口（正常退出时调用，避免残留一个消息循环线程）。
func (h *sessionEndHook) Close() {
	if h == nil {
		return
	}
	h.mu.Lock()
	hwnd := h.hwnd
	h.hwnd = 0
	h.mu.Unlock()
	if hwnd != 0 {
		_, _, _ = procPostMessageW.Call(hwnd, wmClose, 0, 0)
	}
	select {
	case <-h.quit:
	case <-time.After(2 * time.Second):
	}
}
