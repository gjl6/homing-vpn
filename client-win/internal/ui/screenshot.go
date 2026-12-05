//go:build windows

// 本文件提供无管理员权限的界面截图诊断：创建主窗口 → 等布局稳定 → PrintWindow 抓图 → 退出。
// 用于开发/美化时在无人值守环境（无可见桌面）下核对界面效果。

package ui

import (
	"fmt"
	"image"
	"image/png"
	"os"
	"time"
	"unsafe"

	"github.com/lxn/win"
	"golang.org/x/sys/windows"

	"homing/client-win/internal/app"
)

var user32ProcPrintWindow = windows.NewLazySystemDLL("user32.dll").NewProc("PrintWindow")

// RunScreenshot 创建主窗口，delay 后把客户区截图保存到 pngPath，然后退出。
func RunScreenshot(ctrl *app.Controller, pngPath string, delay time.Duration) error {
	m := &Main{ctrl: ctrl, model: &profileTableModel{}}
	if err := m.create(); err != nil {
		return err
	}
	errCh := make(chan error, 1)
	time.AfterFunc(delay, func() {
		m.mw.Synchronize(func() {
			err := captureWindow(m.mw.Handle(), pngPath)
			errCh <- err
			m.exiting.Store(true)
			m.mw.Close()
		})
	})
	m.mw.SetVisible(true)
	_ = m.mw.Activate()
	m.mw.Run()
	select {
	case err := <-errCh:
		return err
	default:
		return nil
	}
}

// captureWindow 用 PrintWindow（仅客户区）把界面渲染到内存位图并写成 PNG。
func captureWindow(hwnd win.HWND, path string) error {
	var rc win.RECT
	if !win.GetClientRect(hwnd, &rc) {
		return fmt.Errorf("GetClientRect 失败")
	}
	w, h := int(rc.Right-rc.Left), int(rc.Bottom-rc.Top)
	if debugPaint {
		var wr win.RECT
		win.GetWindowRect(hwnd, &wr)
		fmt.Fprintf(os.Stderr, "DEBUG capture: window=%+v client=%+v dpi=%d\n", wr, rc, win.GetDpiForWindow(hwnd))
	}
	if w <= 0 || h <= 0 {
		return fmt.Errorf("客户区尺寸异常: %dx%d", w, h)
	}

	hwndDC := win.GetDC(hwnd)
	if hwndDC == 0 {
		return fmt.Errorf("GetDC 失败")
	}
	defer win.ReleaseDC(hwnd, hwndDC)

	memDC := win.CreateCompatibleDC(hwndDC)
	if memDC == 0 {
		return fmt.Errorf("CreateCompatibleDC 失败")
	}
	defer win.DeleteDC(memDC)

	var bi win.BITMAPINFO
	bi.BmiHeader.BiSize = uint32(unsafe.Sizeof(bi.BmiHeader))
	bi.BmiHeader.BiWidth = int32(w)
	bi.BmiHeader.BiHeight = -int32(h) // 负数 = 自上而下
	bi.BmiHeader.BiPlanes = 1
	bi.BmiHeader.BiBitCount = 32
	bi.BmiHeader.BiCompression = win.BI_RGB

	var bits unsafe.Pointer
	hbm := win.CreateDIBSection(memDC, &bi.BmiHeader, win.DIB_RGB_COLORS, &bits, 0, 0)
	if hbm == 0 || bits == nil {
		return fmt.Errorf("CreateDIBSection 失败")
	}
	old := win.SelectObject(memDC, win.HGDIOBJ(hbm))
	defer func() {
		win.SelectObject(memDC, old)
		win.DeleteObject(win.HGDIOBJ(hbm))
	}()

	ret, _, callErr := user32ProcPrintWindow.Call(uintptr(hwnd), uintptr(memDC), 1 /* PW_CLIENTONLY */)
	if ret == 0 {
		return fmt.Errorf("PrintWindow 失败: %v", callErr)
	}

	src := unsafe.Slice((*byte)(bits), w*h*4)
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		row := src[y*w*4:]
		dst := img.Pix[y*img.Stride:]
		for x := 0; x < w; x++ {
			b, g, r := row[x*4], row[x*4+1], row[x*4+2]
			dst[x*4], dst[x*4+1], dst[x*4+2], dst[x*4+3] = r, g, b, 255
		}
	}

	f, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("创建截图文件失败: %w", err)
	}
	defer f.Close()
	if err := png.Encode(f, img); err != nil {
		return fmt.Errorf("写 PNG 失败: %w", err)
	}
	return nil
}
