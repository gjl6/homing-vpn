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
	"strings"
	"sync/atomic"
	"time"

	"github.com/lxn/walk"
	"github.com/lxn/walk/declarative"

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
)

// Main 主窗口。
type Main struct {
	ctrl *app.Controller

	mw   *walk.MainWindow
	ni   *walk.NotifyIcon
	icon *walk.Icon

	lblStatus    *walk.Label
	lblProfile   *walk.Label
	lblEndpoint  *walk.Label
	lblHandshake *walk.Label
	lblTraffic   *walk.Label
	lblProbe     *walk.Label
	lblDiscovery *walk.Label
	lblProxy     *walk.Label
	lblNetwork   *walk.Label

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

	statusGroup := declarative.GroupBox{
		Title:  "连接状态",
		Layout: declarative.Grid{Columns: 2, Margins: declarative.Margins{Left: 10, Top: 10, Right: 10, Bottom: 10}},
		Children: []declarative.Widget{
			declarative.Label{AssignTo: &m.lblStatus, Text: textDisconnected,
				Font: declarative.Font{PointSize: 15, Bold: true}, Row: 0, Column: 0, ColumnSpan: 2},
			declarative.Label{Text: "当前配置：", Row: 1, Column: 0},
			declarative.Label{AssignTo: &m.lblProfile, Text: textDisabled, Row: 1, Column: 1},
			declarative.Label{Text: "端点：", Row: 2, Column: 0},
			declarative.Label{AssignTo: &m.lblEndpoint, Text: textDisabled, Row: 2, Column: 1},
			declarative.Label{Text: "最近握手：", Row: 3, Column: 0},
			declarative.Label{AssignTo: &m.lblHandshake, Text: textDisabled, Row: 3, Column: 1},
			declarative.Label{Text: "流量（收 / 发）：", Row: 4, Column: 0},
			declarative.Label{AssignTo: &m.lblTraffic, Text: textDisabled, Row: 4, Column: 1},
			declarative.Label{Text: "探针：", Row: 5, Column: 0},
			declarative.Label{AssignTo: &m.lblProbe, Text: textDisabled, Row: 5, Column: 1},
			declarative.Label{Text: "公告板：", Row: 6, Column: 0},
			declarative.Label{AssignTo: &m.lblDiscovery, Text: textDisabled, Row: 6, Column: 1},
			declarative.Label{Text: "代理出口：", Row: 7, Column: 0},
			declarative.Label{AssignTo: &m.lblProxy, Text: textDisabled, Row: 7, Column: 1},
			declarative.Label{Text: "物理网络：", Row: 8, Column: 0},
			declarative.Label{AssignTo: &m.lblNetwork, Text: textDisabled, Row: 8, Column: 1},
		},
	}

	profilesGroup := declarative.GroupBox{
		Title:  "配置（双击一行 = 连接）",
		Layout: declarative.VBox{Margins: declarative.Margins{Left: 10, Top: 10, Right: 10, Bottom: 10}},
		Children: []declarative.Widget{
			declarative.TableView{
				AssignTo:                 &m.tv,
				MinSize:                  declarative.Size{Height: 130},
				AlternatingRowBG:         true,
				LastColumnStretched:      true,
				ColumnsOrderable:         false,
				NotSortableByHeaderClick: true,
				Columns: []declarative.TableViewColumn{
					{Title: "名称", Width: 180},
					{Title: "端点", Width: 240},
					{Title: "说明", Width: 200},
					{Title: "状态", Width: 100},
				},
				Model: m.model,
				OnItemActivated: func() {
					m.onConnectSelected()
				},
				OnCurrentIndexChanged: func() {
					m.updateButtons()
				},
			},
			declarative.Composite{
				Layout: declarative.Flow{Spacing: 6},
				Children: []declarative.Widget{
					declarative.PushButton{AssignTo: &m.btnConnect, Text: "连接", OnClicked: func() { m.onConnectSelected() }},
					declarative.PushButton{AssignTo: &m.btnDisconnect, Text: "断开", OnClicked: func() { m.onDisconnect() }},
					declarative.PushButton{AssignTo: &m.btnRebuild, Text: "强制重建", OnClicked: func() { m.onForceRebuild() }},
					declarative.PushButton{Text: "导入文件…", OnClicked: func() { m.onImportFile() }},
					declarative.PushButton{Text: "粘贴导入…", OnClicked: func() { m.onImportPaste() }},
					declarative.PushButton{Text: "公告板", OnClicked: func() { m.onQueryDiscovery() }},
					declarative.PushButton{Text: "代理出口", OnClicked: func() { m.onSelfProxy() }},
					declarative.PushButton{Text: "编辑…", OnClicked: func() { m.onEdit() }},
					declarative.PushButton{Text: "重命名…", OnClicked: func() { m.onRename() }},
					declarative.PushButton{Text: "删除", OnClicked: func() { m.onDelete() }},
					declarative.PushButton{Text: "导出日志…", OnClicked: func() { m.onExportLog() }},
					declarative.PushButton{Text: "设置…", OnClicked: func() { m.onSettings() }},
					declarative.PushButton{Text: "关于", OnClicked: func() { m.onAbout() }},
				},
			},
		},
	}

	logGroup := declarative.GroupBox{
		Title:         "运行日志（最近事件）",
		StretchFactor: 1,
		Layout:        declarative.VBox{Margins: declarative.Margins{Left: 10, Top: 10, Right: 10, Bottom: 10}},
		Children: []declarative.Widget{
			declarative.TextEdit{
				AssignTo:      &m.log,
				ReadOnly:      true,
				VScroll:       true,
				Font:          declarative.Font{Family: "Consolas", PointSize: 9},
				MinSize:       declarative.Size{Height: 140},
				StretchFactor: 1,
			},
		},
	}

	var mw *walk.MainWindow
	desc := declarative.MainWindow{
		AssignTo: &mw,
		Title:    app.MainWindowTitle,
		Size:     declarative.Size{Width: 980, Height: 760},
		MinSize:  declarative.Size{Width: 860, Height: 640},
		Layout:   declarative.VBox{Margins: declarative.Margins{Left: 10, Top: 10, Right: 10, Bottom: 10}},
		Children: []declarative.Widget{
			statusGroup,
			profilesGroup,
			logGroup,
		},
	}
	if err := desc.Create(); err != nil {
		return err
	}
	m.mw = mw
	_ = mw.SetIcon(m.icon)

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

func (m *Main) run() error {
	m.mw.SetVisible(true)
	_ = m.mw.Activate()
	// 后台每 2 秒刷新一次界面（与 daemon tick 对齐）。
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
	m.mw.Run()
	return nil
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
	m.setText(m.lblStatus, statusText(st))
	m.setText(m.lblProfile, textOr(st.ProfileName, textDisabled))
	m.setText(m.lblEndpoint, textOr(st.Endpoint, textDisabled))
	m.setText(m.lblHandshake, handshakeText(st))
	m.setText(m.lblTraffic, trafficText(st.RxBytes, st.TxBytes))
	m.setText(m.lblProbe, probeText(st))
	m.setText(m.lblDiscovery, discoveryText(st))
	m.setText(m.lblProxy, m.proxyText())
	m.setText(m.lblNetwork, networkText(st))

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
	m.model.SetRows(rows)
	// 没有选中行时自动选中「当前配置」或第一行，避免「连接」按钮一直不可用。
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
		}
	}
	m.updateButtons()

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

func (m *Main) setText(l *walk.Label, s string) {
	if l == nil {
		return
	}
	_ = l.SetText(s)
}

func (m *Main) setEnabled(b *walk.PushButton, enabled bool) {
	if b == nil {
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

func statusText(st daemon.Status) string {
	switch {
	case st.Connecting:
		return "连接中…"
	case st.Connected && st.HandshakeAgeSeconds >= 0:
		return "已连接"
	case st.Connected:
		return "已连接（等待握手）"
	default:
		return "未连接"
	}
}

func textOr(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}

func handshakeText(st daemon.Status) string {
	if !st.Connected {
		return textDisabled
	}
	if st.LatestHandshakeUnix <= 0 {
		return "尚未握手"
	}
	age := st.HandshakeAgeSeconds
	if age < 0 {
		age = 0
	}
	return fmt.Sprintf("%d 秒前（%s）", age, time.Unix(st.LatestHandshakeUnix, 0).Format("15:04:05"))
}

func trafficText(rx, tx int64) string {
	return fmt.Sprintf("%s ↓ / %s ↑", formatBytes(rx), formatBytes(tx))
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

func probeText(st daemon.Status) string {
	if !st.Connected {
		return textDisabled
	}
	state := map[string]string{
		"active": "活跃", "idle": "空闲", "suspect": "疑似故障", "off": "已关闭",
	}[st.Probe.State]
	if state == "" {
		state = textOr(st.Probe.State, textDisabled)
	}
	out := fmt.Sprintf("%s（间隔 %ds，失败 %d 次）", state, st.Probe.IntervalSeconds, st.Probe.Failures)
	if st.Probe.Note != "" {
		out += " " + st.Probe.Note
	}
	return out
}

func discoveryText(st daemon.Status) string {
	d := st.Discovery
	if !d.Enabled {
		return "未启用"
	}
	parts := []string{"记录 " + d.Record}
	if d.V4 != "" {
		parts = append(parts, "v4="+d.V4)
	}
	if d.V6 != "" {
		parts = append(parts, "v6="+d.V6)
	}
	if d.LastErr != "" {
		parts = append(parts, "上次失败: "+d.LastErr)
	}
	if d.Fetching {
		parts = append(parts, "查询中…")
	}
	return strings.Join(parts, "；")
}

func networkText(st daemon.Status) string {
	n := st.Network
	var parts []string
	if n.LastSummary != "" {
		parts = append(parts, n.LastSummary)
	}
	if n.LastChangeUnix > 0 {
		parts = append(parts, "上次换网 "+time.Unix(n.LastChangeUnix, 0).Format("15:04:05"))
	}
	if n.RebuildCount > 0 {
		parts = append(parts, fmt.Sprintf("已重建 %d 次", n.RebuildCount))
	}
	if n.PendingRebuild {
		parts = append(parts, "等待重建…")
	}
	if !n.HasDefault && !st.Connected {
		parts = append(parts, "无默认路由（未联网？）")
	}
	if len(parts) == 0 {
		return "未采集"
	}
	return strings.Join(parts, "；")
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
