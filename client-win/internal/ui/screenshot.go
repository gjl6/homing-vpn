//go:build windows

// 本文件提供无管理员权限的界面诊断：创建主窗口后
//   - PrintWindow 抓一帧保存 PNG（--ui-screenshot）；
//   - 连续抓多帧保存到目录（--ui-frames），用于排查闪烁/重绘问题。
// 用于开发/美化时在无人值守环境（无可见桌面）下核对界面效果。

package ui

import (
	"fmt"
	"image"
	"image/png"
	"os"
	"path/filepath"
	"strconv"
	"strings"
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
			img, err := captureClientImage(m.mw.Handle())
			if err == nil {
				err = savePNG(pngPath, img)
			}
			errCh <- err
			m.exiting.Store(true)
			m.mw.Close()
		})
	})
	m.mw.SetVisible(true)
	_ = m.mw.Activate()
	m.startAutoRefresh()
	m.mw.Run()
	select {
	case err := <-errCh:
		return err
	default:
		return nil
	}
}

// RunFrames 创建主窗口后按固定间隔连续抓取多帧（frame-00.png …）保存到 dir 后退出。
// 帧数与间隔可用环境变量 HOMING_UI_FRAMES="count,intervalMs" 调整（默认 8 帧 / 400ms）。
// 用于排查界面闪烁：对比相邻帧哪些区域在变化。
func RunFrames(ctrl *app.Controller, dir string) error {
	count, interval := frameOptions()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("创建帧目录失败: %w", err)
	}
	m := &Main{ctrl: ctrl, model: &profileTableModel{}}
	if err := m.create(); err != nil {
		return err
	}
	errCh := make(chan error, 1)
	index := 0
	var capture func()
	capture = func() {
		m.mw.Synchronize(func() {
			var err error
			if index < count {
				var img *image.RGBA
				img, err = captureClientImage(m.mw.Handle())
				if err == nil {
					path := filepath.Join(dir, fmt.Sprintf("frame-%02d.png", index))
					err = savePNG(path, img)
				}
				index++
				if err == nil && index < count {
					time.AfterFunc(interval, capture)
					return
				}
			}
			errCh <- err
			m.exiting.Store(true)
			m.mw.Close()
		})
	}
	time.AfterFunc(time.Second, capture)
	m.mw.SetVisible(true)
	_ = m.mw.Activate()
	m.startAutoRefresh()
	m.mw.Run()
	select {
	case err := <-errCh:
		return err
	default:
		return nil
	}
}

// frameOptions 解析 --ui-frames 的帧数与间隔，格式 "count,intervalMs"。
func frameOptions() (int, time.Duration) {
	count, interval := 8, 400*time.Millisecond
	parts := strings.Split(os.Getenv("HOMING_UI_FRAMES"), ",")
	if len(parts) > 0 {
		if n, err := strconv.Atoi(strings.TrimSpace(parts[0])); err == nil && n > 0 && n <= 120 {
			count = n
		}
	}
	if len(parts) > 1 {
		if ms, err := strconv.Atoi(strings.TrimSpace(parts[1])); err == nil && ms >= 50 && ms <= 5000 {
			interval = time.Duration(ms) * time.Millisecond
		}
	}
	return count, interval
}

// captureClientImage 用 PrintWindow（仅客户区）把窗口渲染到内存位图。
func captureClientImage(hwnd win.HWND) (*image.RGBA, error) {
	var rc win.RECT
	if !win.GetClientRect(hwnd, &rc) {
		return nil, fmt.Errorf("GetClientRect 失败")
	}
	w, h := int(rc.Right-rc.Left), int(rc.Bottom-rc.Top)
	if debugPaint {
		var wr win.RECT
		win.GetWindowRect(hwnd, &wr)
		fmt.Fprintf(os.Stderr, "DEBUG capture: window=%+v client=%+v dpi=%d\n", wr, rc, win.GetDpiForWindow(hwnd))
	}
	if w <= 0 || h <= 0 {
		return nil, fmt.Errorf("客户区尺寸异常: %dx%d", w, h)
	}

	hwndDC := win.GetDC(hwnd)
	if hwndDC == 0 {
		return nil, fmt.Errorf("GetDC 失败")
	}
	defer win.ReleaseDC(hwnd, hwndDC)

	memDC := win.CreateCompatibleDC(hwndDC)
	if memDC == 0 {
		return nil, fmt.Errorf("CreateCompatibleDC 失败")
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
		return nil, fmt.Errorf("CreateDIBSection 失败")
	}
	old := win.SelectObject(memDC, win.HGDIOBJ(hbm))
	defer func() {
		win.SelectObject(memDC, old)
		win.DeleteObject(win.HGDIOBJ(hbm))
	}()

	ret, _, callErr := user32ProcPrintWindow.Call(uintptr(hwnd), uintptr(memDC), 1 /* PW_CLIENTONLY */)
	if ret == 0 {
		return nil, fmt.Errorf("PrintWindow 失败: %v", callErr)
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
	return img, nil
}

func savePNG(path string, img image.Image) error {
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
