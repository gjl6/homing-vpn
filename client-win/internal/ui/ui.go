//go:build windows

// Package ui 是 Windows 原生窗口界面（walk）：状态卡 + 配置列表 + 日志面板 + 系统托盘。
//
// 所有界面更新都在 UI 线程（walk 的 message loop）里做；后台操作（连接 / 查询公告板 /
// 代理接口）在 goroutine 里执行完后用 mw.Synchronize 回到 UI 线程。
package ui

import (
	"context"
	_ "embed"
	"fmt"
	"image/png"
	"os"
	"strings"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/lxn/walk"
	"github.com/lxn/walk/declarative"
	"github.com/lxn/win"

	"homing/client-win/internal/app"
	"homing/client-win/internal/daemon"
	"homing/client-win/internal/profile"
)

//go:embed homing.png
var iconPNG []byte

const (
	textDisconnected = "未连接"
	textDisabled     = "—"
	msgBoxYes        = 6
	// spiGetWorkArea 是 Win32 SystemParametersInfo 的 SPI_GETWORKAREA。
	spiGetWorkArea = 0x0030
)

// Main 主窗口。
type Main struct {
	ctrl *app.Controller

	mw   *walk.MainWindow
	ni   *walk.NotifyIcon
	icon *walk.Icon

	fonts *uiFonts
	hero  *heroWidget
	tiles *statBoard

	tv    *walk.TableView
	model *profileTableModel
	log   *walk.TextEdit

	btnConnect    *walk.PushButton
	btnDisconnect *walk.PushButton
	btnRebuild    *walk.PushButton

	exiting       atomic.Bool
	busy          bool
	trayHintShown bool
	lastClickTime time.Time
	lastLogText   string
}

// Run 创建并运行主窗口（阻塞到退出）。
func Run(ctrl *app.Controller) error {
	m := &Main{ctrl: ctrl, model: &profileTableModel{}}
	if err := m.create(); err != nil {
		return err
	}
	return m.run()
}

// RunSelfTest 创建主窗口并短暂显示后自动关闭，用于不需要管理员权限的 UI 自检
// （验证资源/manifest、Common Controls 6 与工具提示初始化正常，不会真的连接隧道）。
func RunSelfTest(ctrl *app.Controller, timeout time.Duration) error {
	m := &Main{ctrl: ctrl, model: &profileTableModel{}}
	if err := m.create(); err != nil {
		return err
	}
	if timeout > 0 {
		time.AfterFunc(timeout, func() {
			m.mw.Synchronize(func() {
				m.exiting.Store(true)
				m.mw.Close()
			})
		})
	}
	return m.run()
}

func (m *Main) create() error {
	icon, err := loadIcon()
	if err != nil {
		return err
	}
	m.icon = icon
	m.hero = &heroWidget{}
	m.tiles = &statBoard{}

	fontBody := declarative.Font{Family: uiFontFamily, PointSize: 10}
	fontSmall := declarative.Font{Family: uiFontFamily, PointSize: 9}
	fontSection := declarative.Font{Family: uiFontFamily, PointSize: 12, Bold: true}
	fontPrimary := declarative.Font{Family: uiFontFamily, PointSize: 10, Bold: true}
	fontMono := declarative.Font{Family: monoFamily, PointSize: 9}

	actionBar := declarative.Composite{
		Layout: declarative.HBox{MarginsZero: true, Spacing: 8, Alignment: declarative.AlignHNearVCenter},
		Children: []declarative.Widget{
			declarative.PushButton{
				AssignTo:    &m.btnConnect,
				Text:        "连接",
				Font:        fontPrimary,
				MinSize:     declarative.Size{Width: 120, Height: 38},
				ToolTipText: "连接当前选中的配置（也可双击列表行）",
				OnClicked:   func() { m.onConnectSelected() },
			},
			declarative.PushButton{
				AssignTo:  &m.btnDisconnect,
				Text:      "断开",
				Font:      fontBody,
				MinSize:   declarative.Size{Width: 100, Height: 38},
				OnClicked: func() { m.onDisconnect() },
			},
			declarative.PushButton{
				AssignTo:    &m.btnRebuild,
				Text:        "强制重建",
				Font:        fontBody,
				MinSize:     declarative.Size{Width: 120, Height: 38},
				ToolTipText: "拆掉当前隧道并立即重建（换网后卡住时使用）",
				OnClicked:   func() { m.onForceRebuild() },
			},
			declarative.HSpacer{},
			declarative.Label{Text: "状态每 2 秒自动刷新", Font: fontSmall, TextColor: colorFaint},
		},
	}

	table := declarative.TableView{
		AssignTo:                 &m.tv,
		Font:                     fontBody,
		MinSize:                  declarative.Size{Height: 96},
		StretchFactor:            1,
		AlternatingRowBG:         true,
		LastColumnStretched:      true,
		ColumnsOrderable:         false,
		NotSortableByHeaderClick: true,
		CustomHeaderHeight:       30,
		CustomRowHeight:          30,
		Background:               declarative.SolidColorBrush{Color: colorCard},
		Columns: []declarative.TableViewColumn{
			{Title: "名称", Width: 200},
			{Title: "端点", Width: 214},
			{Title: "说明", Width: 186},
			{Title: "状态", Width: 110, StyleCell: m.styleStatusCell},
		},
		Model: m.model,
		OnItemActivated: func() {
			m.onConnectSelected()
		},
		OnCurrentIndexChanged: func() {
			m.updateButtons()
		},
	}

	buttonSize := declarative.Size{Width: 126, Height: 30}
	ops := declarative.Composite{
		Layout: declarative.Grid{Columns: 2, Spacing: 8},
		Children: []declarative.Widget{
			secondaryButton("导入文件…", buttonSize, fontSmall, m.onImportFile),
			secondaryButton("粘贴导入…", buttonSize, fontSmall, m.onImportPaste),
			secondaryButton("编辑…", buttonSize, fontSmall, m.onEdit),
			secondaryButton("重命名…", buttonSize, fontSmall, m.onRename),
			secondaryButton("删除", buttonSize, fontSmall, m.onDelete),
			secondaryButton("公告板", buttonSize, fontSmall, m.onQueryDiscovery),
			secondaryButton("代理出口", buttonSize, fontSmall, m.onSelfProxy),
			secondaryButton("导出日志…", buttonSize, fontSmall, m.onExportLog),
			secondaryButton("设置…", buttonSize, fontSmall, m.onSettings),
			secondaryButton("关于", buttonSize, fontSmall, m.onAbout),
		},
	}

	middleRow := declarative.Composite{
		Layout:        declarative.HBox{MarginsZero: true, Spacing: 14},
		StretchFactor: 1,
		Children: []declarative.Widget{
			declarative.Composite{
				Layout:        declarative.VBox{MarginsZero: true, Spacing: 8},
				StretchFactor: 1,
				Children: []declarative.Widget{
					sectionHeader("配置", "双击一行即可连接", fontSection, fontSmall),
					table,
				},
			},
			declarative.Composite{
				Layout:  declarative.VBox{MarginsZero: true, Spacing: 8},
				MinSize: declarative.Size{Width: 270},
				MaxSize: declarative.Size{Width: 270},
				Children: []declarative.Widget{
					sectionHeader("操作", "", fontSection, fontSmall),
					ops,
					declarative.VSpacer{},
				},
			},
		},
	}

	logSection := declarative.Composite{
		Layout:        declarative.VBox{MarginsZero: true, Spacing: 8},
		StretchFactor: 1,
		Children: []declarative.Widget{
			sectionHeader("运行日志", "最近 250 行 · 自动滚动", fontSection, fontSmall),
			declarative.TextEdit{
				AssignTo:      &m.log,
				ReadOnly:      true,
				VScroll:       true,
				Font:          fontMono,
				MinSize:       declarative.Size{Height: 92},
				StretchFactor: 1,
				Background:    declarative.SolidColorBrush{Color: colorCard},
			},
		},
	}

	var mw *walk.MainWindow
	desc := declarative.MainWindow{
		AssignTo:   &mw,
		Title:      app.MainWindowTitle,
		Size:       declarative.Size{Width: 1080, Height: 860},
		MinSize:    declarative.Size{Width: 1000, Height: 620},
		Font:       fontBody,
		Background: declarative.SolidColorBrush{Color: colorPageBG},
		Layout: declarative.VBox{
			Margins: declarative.Margins{Left: 18, Top: 12, Right: 18, Bottom: 10},
			Spacing: 8,
		},
		Children: []declarative.Widget{
			declarative.CustomWidget{
				AssignTo:            &m.hero.cw,
				MinSize:             declarative.Size{Height: 96},
				MaxSize:             declarative.Size{Height: 96},
				InvalidatesOnResize: true,
				PaintMode:           declarative.PaintNoErase, // 自绘铺满背景，避免擦除闪烁
				Paint:               m.hero.paint,
			},
			actionBar,
			declarative.CustomWidget{
				AssignTo:            &m.tiles.cw,
				MinSize:             declarative.Size{Height: 80},
				MaxSize:             declarative.Size{Height: 80},
				InvalidatesOnResize: true,
				PaintMode:           declarative.PaintNoErase,
				Paint:               m.tiles.paint,
			},
			middleRow,
			logSection,
		},
	}
	if err := desc.Create(); err != nil {
		return err
	}
	m.mw = mw
	_ = mw.SetIcon(m.icon)
	m.fonts = newUIFonts()
	m.hero.fonts = m.fonts
	m.tiles.fonts = m.fonts
	m.fitWindowToScreen()

	// 窗口关闭 → 最小化到托盘。
	mw.Closing().Attach(func(canceled *bool, reason walk.CloseReason) {
		if m.exiting.Load() {
			return
		}
		*canceled = true
		m.hideToTray()
	})

	if err := m.setupTray(); err != nil {
		app.MessageBox(app.AppName, "创建系统托盘图标失败："+err.Error()+"\n仍可使用主窗口按钮操作。", app.MsgBoxIconWarning)
	}
	m.refresh()
	return nil
}

// styleStatusCell 让「当前连接」高亮为绿色加粗。
func (m *Main) styleStatusCell(style *walk.CellStyle) {
	rows := m.model.Rows()
	if style.Row() < 0 || style.Row() >= len(rows) {
		return
	}
	switch rows[style.Row()].Status {
	case "当前连接":
		style.TextColor = colorOK
		if m.fonts != nil && m.fonts.cellOK != nil {
			style.Font = m.fonts.cellOK
		}
	case "连接中":
		style.TextColor = colorWarn
	}
}

// fitWindowToScreen 让初始窗口不超过当前屏幕工作区（150% 缩放的小屏上 1080x860 会超出屏幕）。
func (m *Main) fitWindowToScreen() {
	if m.mw == nil {
		return
	}
	dpi := m.mw.DPI()
	var wa win.RECT
	if !win.SystemParametersInfo(spiGetWorkArea, 0, unsafe.Pointer(&wa), 0) {
		return
	}
	work := walk.SizeTo96DPI(walk.Size{
		Width:  int(wa.Right - wa.Left),
		Height: int(wa.Bottom - wa.Top),
	}, dpi)
	cur := m.mw.Size()
	maxW, maxH := work.Width*94/100, work.Height*94/100
	w, h := cur.Width, cur.Height
	if w > maxW {
		w = maxW
	}
	if h > maxH {
		h = maxH
	}
	if w < cur.Width || h < cur.Height {
		if err := m.mw.SetSize(walk.Size{Width: w, Height: h}); err != nil {
			return
		}
	}
	// 居中到主屏工作区（主屏原点为 0,0）。
	b := m.mw.Bounds()
	if b.Width <= work.Width && b.Height <= work.Height {
		x := (work.Width - b.Width) / 2
		y := (work.Height - b.Height) / 2
		_ = m.mw.SetBounds(walk.Rectangle{X: x, Y: y, Width: b.Width, Height: b.Height})
	}
}

// run 显示窗口并进入消息循环（阻塞到退出）。
func (m *Main) run() error {
	m.mw.SetVisible(true)
	_ = m.mw.Activate()
	m.startAutoRefresh()
	m.mw.Run()
	return nil
}

// startAutoRefresh 启动后台刷新：每 2 秒把 daemon 状态同步到界面（与 daemon tick 对齐）。
// 注意：内容没变时自绘卡片不会重绘（hero/tiles 的 set 返回 false），避免周期性闪烁。
func (m *Main) startAutoRefresh() {
	go func() {
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for range ticker.C {
			if m.exiting.Load() {
				return
			}
			m.mw.Synchronize(m.refresh)
		}
	}()
}

// loadIcon 加载内嵌图标。
func loadIcon() (*walk.Icon, error) {
	if len(iconPNG) == 0 {
		return nil, fmt.Errorf("图标资源为空")
	}
	img, err := png.Decode(strings.NewReader(string(iconPNG)))
	if err != nil {
		return nil, fmt.Errorf("图标解码失败: %w", err)
	}
	icon, err := walk.NewIconFromImage(img)
	if err != nil {
		return nil, fmt.Errorf("创建图标失败: %w", err)
	}
	return icon, nil
}

// ------------------------------- 托盘 -------------------------------

func (m *Main) setupTray() error {
	ni, err := walk.NewNotifyIcon(m.mw)
	if err != nil {
		return err
	}
	m.ni = ni
	if err := ni.SetIcon(m.icon); err != nil {
		return err
	}
	if err := ni.SetToolTip(app.MainWindowTitle + "\n双击显示主窗口"); err != nil {
		return err
	}
	menuItems := []struct {
		text string
		fn   func()
	}{
		{"显示主窗口", m.showWindow},
		{"连接", m.onConnectSelected},
		{"断开", m.onDisconnect},
		{"强制重建", m.onForceRebuild},
	}
	for _, item := range menuItems {
		a := walk.NewAction()
		if err := a.SetText(item.text); err != nil {
			return err
		}
		fn := item.fn
		a.Triggered().Attach(func() { fn() })
		if err := ni.ContextMenu().Actions().Add(a); err != nil {
			return err
		}
	}
	if err := ni.ContextMenu().Actions().Add(walk.NewSeparatorAction()); err != nil {
		return err
	}
	quit := walk.NewAction()
	if err := quit.SetText("退出"); err != nil {
		return err
	}
	quit.Triggered().Attach(m.quit)
	if err := ni.ContextMenu().Actions().Add(quit); err != nil {
		return err
	}
	// 双击（400ms 内两次左键抬起）显示主窗口。
	ni.MouseUp().Attach(func(x, y int, button walk.MouseButton) {
		if button != walk.LeftButton {
			return
		}
		now := time.Now()
		if now.Sub(m.lastClickTime) < 400*time.Millisecond {
			m.showWindow()
		}
		m.lastClickTime = now
	})
	ni.MessageClicked().Attach(func() { m.showWindow() })
	return ni.SetVisible(true)
}

func (m *Main) showWindow() {
	if m.mw == nil {
		return
	}
	m.mw.SetVisible(true)
	_ = m.mw.BringToTop()
	_ = m.mw.Activate()
}

func (m *Main) hideToTray() {
	m.mw.Hide()
	if m.ni != nil && !m.trayHintShown {
		m.trayHintShown = true
		_ = m.ni.ShowInfo(app.AppName, "程序已最小化到系统托盘，双击图标可恢复窗口。\n退出请使用托盘菜单「退出」。")
	}
}

// quit 退出程序：拆隧道、保存设置、销毁托盘。
func (m *Main) quit() {
	if !m.exiting.CompareAndSwap(false, true) {
		return
	}
	if m.ni != nil {
		_ = m.ni.SetVisible(false)
		_ = m.ni.Dispose()
	}
	m.ctrl.Shutdown()
	if m.mw != nil {
		m.mw.Close()
	}
	walk.App().Exit(0)
}

// ------------------------------- 界面刷新 -------------------------------

func (m *Main) refresh() {
	st := m.ctrl.Snapshot()
	if os.Getenv("HOMING_UI_DEMO") != "" {
		st = demoStatus()
	}

	// 配置列表
	profiles := m.ctrl.Profiles()
	active := m.ctrl.ActiveProfileID()
	rows := make([]profileRow, 0, len(profiles))
	for _, p := range profiles {
		rows = append(rows, profileRow{
			ID:       p.ID,
			Name:     p.Name,
			Endpoint: endpointOfRaw(p.Raw),
			Note:     p.Format + " / " + time.Unix(p.ImportedAt, 0).Format("2006-01-02 15:04"),
			Status:   profileStatusText(p.ID, active, st),
		})
	}
	rowsChanged := m.model.SetRows(rows)
	// 没有选中行时自动选中「当前配置」或第一行，避免「连接」按钮一直不可用。
	idxReset := false
	if len(rows) > 0 {
		idx := m.tv.CurrentIndex()
		if idx < 0 || idx >= len(rows) {
			target := 0
			for i, r := range rows {
				if r.ID == active {
					target = i
					break
				}
			}
			_ = m.tv.SetCurrentIndex(target)
			idxReset = true
		}
	}

	// 顶部状态横幅与指标磁贴（自绘，UI 线程内更新；内容不变时不重绘）。
	heroChanged, tilesChanged := false, false
	if m.hero != nil && m.hero.cw != nil {
		name := st.ProfileName
		endpoint := ""
		if idx := m.tv.CurrentIndex(); idx >= 0 && idx < len(rows) {
			if name == "" {
				name = rows[idx].Name
			}
			endpoint = rows[idx].Endpoint
		}
		heroChanged = m.hero.set(st, name, endpoint)
	}
	if m.tiles != nil && m.tiles.cw != nil {
		note := st.SelfProxyNote
		if note == "" {
			note = m.proxyText()
		}
		tilesChanged = m.tiles.set(st, note)
	}
	m.updateButtons()
	if debugPaint {
		fmt.Fprintf(os.Stderr, "DEBUG refresh: rows=%v idxReset=%v hero=%v tiles=%v\n",
			rowsChanged, idxReset, heroChanged, tilesChanged)
	}

	// 日志
	logText := strings.Join(m.ctrl.LogLines(250), "\r\n")
	if logText != m.lastLogText {
		m.lastLogText = logText
		_ = m.log.SetText(logText)
		m.log.SetTextSelection(len(logText), len(logText))
		m.log.ScrollToCaret()
	}
}

func (m *Main) updateButtons() {
	st := m.ctrl.Snapshot()
	connected := st.Connected
	connecting := st.Connecting
	hasSelection := m.selectedProfileID() != ""
	m.setEnabled(m.btnConnect, !connected && !connecting && hasSelection && !m.busy)
	m.setEnabled(m.btnDisconnect, (connected || connecting) && !m.busy)
	m.setEnabled(m.btnRebuild, connected && !connecting && !m.busy)
}

func (m *Main) setEnabled(b *walk.PushButton, enabled bool) {
	if b == nil || b.Enabled() == enabled {
		return
	}
	b.SetEnabled(enabled)
}

func (m *Main) selectedProfileID() string {
	if m.tv == nil {
		return ""
	}
	idx := m.tv.CurrentIndex()
	rows := m.model.Rows()
	if idx < 0 || idx >= len(rows) {
		return ""
	}
	return rows[idx].ID
}

func (m *Main) proxyText() string {
	note := m.ctrl.SelfProxyNote()
	if note == "" {
		return "未查询（连接后自动/手动查询）"
	}
	return note
}

// ------------------------------- 后台任务 -------------------------------

// runAsync 在后台执行操作，完成后回到 UI 线程刷新；失败弹窗。
func (m *Main) runAsync(action string, fn func() error) {
	if m.busy {
		return
	}
	m.busy = true
	m.updateButtons()
	go func() {
		err := fn()
		m.mw.Synchronize(func() {
			m.busy = false
			if err != nil {
				walk.MsgBox(m.mw, action, err.Error(), walk.MsgBoxIconError)
			}
			m.refresh()
		})
	}()
}

// ------------------------------- 按钮动作 -------------------------------

func (m *Main) onConnectSelected() {
	id := m.selectedProfileID()
	if id == "" {
		walk.MsgBox(m.mw, "连接", "请先在配置列表里选择一份配置。", walk.MsgBoxIconInformation)
		return
	}
	m.runAsync("连接失败", func() error { return m.ctrl.Connect(id) })
}

func (m *Main) onDisconnect() {
	m.runAsync("断开失败", m.ctrl.Disconnect)
}

func (m *Main) onForceRebuild() {
	m.runAsync("重建失败", m.ctrl.ForceRebuild)
}

func (m *Main) onQueryDiscovery() {
	m.runAsync("查询公告板失败", func() error {
		res, err := m.ctrl.QueryDiscovery()
		if err != nil {
			return err
		}
		text := fmt.Sprintf("公告板端点：\r\nv4 = %s\r\nv6 = %s\r\n更新时间 = %s\r\nDNS 来源 = %s",
			textOr(res.V4, "（无）"), textOr(res.V6, "（无）"), textOr(res.TS, "（无）"), textOr(res.Source, "（未知）"))
		m.mw.Synchronize(func() {
			walk.MsgBox(m.mw, "公告板查询结果", text, walk.MsgBoxIconInformation)
		})
		return nil
	})
}

func (m *Main) onSelfProxy() {
	if !m.ctrl.IsConnected() {
		walk.MsgBox(m.mw, "代理出口", "请先连接隧道，代理自助接口需要经隧道访问。", walk.MsgBoxIconInformation)
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		st, err := m.ctrl.RefreshSelfProxy(ctx)
		m.mw.Synchronize(func() {
			if err != nil {
				walk.MsgBox(m.mw, "代理出口", err.Error(), walk.MsgBoxIconWarning)
				return
			}
			if !st.Allowed {
				walk.MsgBox(m.mw, "代理出口", st.Describe(), walk.MsgBoxIconWarning)
				return
			}
			action := "开启"
			if st.Enabled {
				action = "关闭"
			}
			text := fmt.Sprintf("当前状态：%s\n服务端说明：%s\n\n是否%s代理出口？",
				st.Describe(), textOr(st.Message, "（无）"), action)
			if walk.MsgBox(m.mw, "代理出口", text, walk.MsgBoxYesNo|walk.MsgBoxIconQuestion) != msgBoxYes {
				return
			}
			go func() {
				ctx2, cancel2 := context.WithTimeout(context.Background(), 8*time.Second)
				defer cancel2()
				st2, err2 := m.ctrl.ToggleSelfProxy(ctx2)
				m.mw.Synchronize(func() {
					if err2 != nil {
						walk.MsgBox(m.mw, "代理出口", err2.Error(), walk.MsgBoxIconError)
					} else {
						walk.MsgBox(m.mw, "代理出口", "已切换："+st2.Describe(), walk.MsgBoxIconInformation)
					}
					m.refresh()
				})
			}()
		})
	}()
}

// ------------------------------- 文本工具 -------------------------------

func textOr(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}

func formatBytes(n int64) string {
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	units := []string{"KB", "MB", "GB", "TB"}
	v := float64(n)
	for _, u := range units {
		v /= 1024
		if v < 1024 {
			if v < 10 {
				return fmt.Sprintf("%.2f %s", v, u)
			}
			return fmt.Sprintf("%.1f %s", v, u)
		}
	}
	return fmt.Sprintf("%.1f PB", v/1024)
}

// profileStatusText 返回配置列表「状态」列文字。
func profileStatusText(profileID, activeID string, st daemon.Status) string {
	if activeID != "" && profileID == activeID {
		if st.Connected {
			return "当前连接"
		}
		if st.Connecting {
			return "连接中"
		}
		return "已选中"
	}
	return ""
}

// endpointOfRaw 从原始配置里提取端点（解析失败时显示 —）。
func endpointOfRaw(raw string) string {
	p, err := profile.Parse([]byte(raw))
	if err != nil {
		return "配置无效"
	}
	if len(p.Peers) > 0 && p.Peers[0].Endpoint != "" {
		return p.Peers[0].Endpoint
	}
	if len(p.Endpoints) > 0 {
		return p.Endpoints[0]
	}
	return textDisabled
}
