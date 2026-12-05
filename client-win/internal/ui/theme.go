//go:build windows

// 本文件是 Windows 主界面的视觉主题：调色板 / 字体 / 自绘卡片（状态横幅、指标磁贴）。
//
// walk 的原生控件外观由系统主题决定，无法做圆角/配色；需要「现代」观感的部分
// （顶部状态横幅、四个指标磁贴）用 walk.CustomWidget 自绘，其余控件通过字体、
// 间距与布局统一风格。

package ui

import (
	"fmt"
	"os"
	"time"

	"github.com/lxn/walk"
	"github.com/lxn/walk/declarative"

	"homing/client-win/internal/daemon"
)

// debugPaint 由环境变量 HOMING_UI_DEBUG 控制，打印自绘图尺寸/DPI 便于排查。
var debugPaint = os.Getenv("HOMING_UI_DEBUG") != ""

// ------------------------------- 调色板 -------------------------------

var (
	colorPageBG   = walk.RGB(242, 245, 249) // 窗口底色
	colorCard     = walk.RGB(255, 255, 255) // 卡片底色
	colorCardEdge = walk.RGB(226, 232, 240) // 卡片描边
	colorDivider  = walk.RGB(235, 239, 245) // 分割线色

	colorText    = walk.RGB(30, 41, 59)    // 主文字
	colorSubText = walk.RGB(100, 116, 139) // 次要文字
	colorFaint   = walk.RGB(148, 163, 184) // 更弱的提示文字

	colorAccent = walk.RGB(37, 99, 235)   // 主色（蓝）
	colorOK     = walk.RGB(22, 163, 74)   // 正常（绿）
	colorWarn   = walk.RGB(217, 119, 6)   // 连接中 / 等待握手（琥珀）
	colorError  = walk.RGB(220, 38, 38)   // 异常（红）
	colorIdle   = walk.RGB(148, 163, 184) // 未连接（灰）
)

const (
	uiFontFamily = "Microsoft YaHei UI"
	monoFamily   = "Consolas"
)

// uiFonts 是自绘与表格共用的一组字体（窗口创建后初始化一次）。
type uiFonts struct {
	status  *walk.Font // 状态大标题
	uptime  *walk.Font // 连接时长
	small   *walk.Font // 小号说明
	smallBo *walk.Font // 小号加粗
	value   *walk.Font // 磁贴数值
	title   *walk.Font // 磁贴标题
	cellOK  *walk.Font // 「当前连接」单元格
}

func newUIFonts() *uiFonts {
	return &uiFonts{
		status:  mustFont(uiFontFamily, 20, walk.FontBold),
		uptime:  mustFont(monoFamily, 15, walk.FontBold),
		small:   mustFont(uiFontFamily, 9, 0),
		smallBo: mustFont(uiFontFamily, 9, walk.FontBold),
		value:   mustFont(uiFontFamily, 12, walk.FontBold),
		title:   mustFont(uiFontFamily, 9, 0),
		cellOK:  mustFont(uiFontFamily, 10, walk.FontBold),
	}
}

func mustFont(family string, pointSize int, style walk.FontStyle) *walk.Font {
	f, err := walk.NewFont(family, pointSize, style)
	if err != nil {
		return nil
	}
	return f
}

// sectionHeader 生成「分区标题 + 右侧灰色提示」的一行。
func sectionHeader(title, hint string, titleFont, hintFont declarative.Font) declarative.Composite {
	children := []declarative.Widget{
		declarative.Label{Text: title, Font: titleFont, TextColor: colorText},
		declarative.HSpacer{},
	}
	if hint != "" {
		children = append(children, declarative.Label{Text: hint, Font: hintFont, TextColor: colorFaint})
	}
	return declarative.Composite{
		Layout:   declarative.HBox{MarginsZero: true, Spacing: 8, Alignment: declarative.AlignHNearVCenter},
		Children: children,
	}
}

// secondaryButton 生成一行里的次级操作按钮。
func secondaryButton(text string, size declarative.Size, font declarative.Font, onClick func()) declarative.PushButton {
	return declarative.PushButton{Text: text, Font: font, MinSize: size, OnClicked: onClick}
}

// ------------------------------- 绘制工具 -------------------------------

// tint 把颜色与白色混合（ratio=0 返回原色，ratio=1 返回白色）。
func tint(c walk.Color, ratio float64) walk.Color {
	if ratio <= 0 {
		return c
	}
	if ratio > 1 {
		ratio = 1
	}
	blend := func(v byte) byte {
		return byte(float64(v) + (255-float64(v))*ratio)
	}
	return walk.RGB(blend(c.R()), blend(c.G()), blend(c.B()))
}

// paintCard 画一张带细描边的圆角白卡片。
func paintCard(canvas *walk.Canvas, b walk.Rectangle, fill, edge walk.Color, radius int) error {
	if err := fillRoundRect(canvas, edge, b, radius); err != nil {
		return err
	}
	inner := walk.Rectangle{X: b.X + 1, Y: b.Y + 1, Width: b.Width - 2, Height: b.Height - 2}
	if inner.Width <= 0 || inner.Height <= 0 {
		return nil
	}
	return fillRoundRect(canvas, fill, inner, radius-1)
}

func fillRoundRect(canvas *walk.Canvas, c walk.Color, b walk.Rectangle, radius int) error {
	if radius < 0 {
		radius = 0
	}
	brush, err := walk.NewSolidColorBrush(c)
	if err != nil {
		return err
	}
	defer brush.Dispose()
	return canvas.FillRoundedRectangle(brush, b, walk.Size{Width: radius, Height: radius})
}

func fillCircle(canvas *walk.Canvas, c walk.Color, b walk.Rectangle) error {
	brush, err := walk.NewSolidColorBrush(c)
	if err != nil {
		return err
	}
	defer brush.Dispose()
	return canvas.FillEllipse(brush, b)
}

func fillRect(canvas *walk.Canvas, c walk.Color, b walk.Rectangle) error {
	brush, err := walk.NewSolidColorBrush(c)
	if err != nil {
		return err
	}
	defer brush.Dispose()
	return canvas.FillRectangle(brush, b)
}

// customWidgetBounds 返回自绘控件的客户区尺寸（1/96 单位）。
// 注意不能用 canvas.Bounds()：它取的是 HDC 的屏幕尺寸，而不是控件尺寸。
func customWidgetBounds(cw *walk.CustomWidget) walk.Rectangle {
	if cw == nil {
		return walk.Rectangle{}
	}
	cb := cw.ClientBounds()
	return walk.Rectangle{Width: cb.Width, Height: cb.Height}
}

func drawText(canvas *walk.Canvas, text string, font *walk.Font, color walk.Color, b walk.Rectangle,
	format walk.DrawTextFormat) error {
	if font == nil || text == "" {
		return nil
	}
	return canvas.DrawText(text, font, color, b, format)
}

// ------------------------------- 顶部状态横幅 -------------------------------

// heroWidget 是顶部的大号状态卡片：状态圆点 + 状态标题 + 配置/端点说明，
// 右侧是连接时长、最近握手与累计流量。内容由 UI 线程通过 set 更新。
type heroWidget struct {
	cw    *walk.CustomWidget
	fonts *uiFonts

	status    string
	detail1   string
	detail2   string
	uptime    string
	handshake string
	traffic   string
	dot       walk.Color
	textColor walk.Color
}

// set 更新横幅内容；内容没变时返回 false（不重绘，避免周期性闪烁）。
func (h *heroWidget) set(st daemon.Status, profileName, endpointFallback string) bool {
	next := heroWidget{
		cw:        h.cw,
		fonts:     h.fonts,
		dot:       statusDotColor(st),
		status:    statusCardText(st),
		uptime:    statusUptime(st),
		handshake: "最近握手　" + shortHandshakeText(st),
		traffic:   fmt.Sprintf("流量　↓ %s　↑ %s", formatBytes(st.RxBytes), formatBytes(st.TxBytes)),
	}
	next.textColor = next.dot
	if !st.Connected && !st.Connecting {
		next.textColor = colorSubText
	}
	next.detail1 = "配置：" + textOr(profileName, "未选择")
	endpoint := st.Endpoint
	if endpoint == "" {
		endpoint = endpointFallback
	}
	next.detail2 = "端点：" + textOr(endpoint, "—")
	if st.Connected {
		next.detail2 += fmt.Sprintf("　·　MTU 1420　·　后端 %s", textOr(st.Backend, "userspace"))
	}

	if next.dot == h.dot && next.textColor == h.textColor &&
		next.status == h.status && next.detail1 == h.detail1 && next.detail2 == h.detail2 &&
		next.uptime == h.uptime && next.handshake == h.handshake && next.traffic == h.traffic {
		return false
	}
	h.dot, h.textColor = next.dot, next.textColor
	h.status, h.detail1, h.detail2 = next.status, next.detail1, next.detail2
	h.uptime, h.handshake, h.traffic = next.uptime, next.handshake, next.traffic
	if h.cw != nil {
		h.cw.Invalidate()
	}
	return true
}

func (h *heroWidget) paint(canvas *walk.Canvas, update walk.Rectangle) error {
	b := customWidgetBounds(h.cw)
	if debugPaint {
		fmt.Fprintf(os.Stderr, "DEBUG hero paint: bounds=%+v dpi=%d\n", b, canvas.DPI())
	}
	if b.Width <= 8 || b.Height <= 8 {
		return nil
	}
	f := h.fonts
	if f == nil {
		f = newUIFonts()
	}

	// PaintNoErase：自己铺满整块背景，避免系统先擦成灰色再画卡片造成闪烁。
	if err := fillRect(canvas, colorPageBG, b); err != nil {
		return err
	}
	if err := paintCard(canvas, b, colorCard, colorCardEdge, 14); err != nil {
		return err
	}

	// 左侧彩色竖条（状态色）。
	barHeight := b.Height - 44
	if barHeight > 74 {
		barHeight = 74
	}
	bar := walk.Rectangle{X: b.X + 20, Y: b.Y + 22, Width: 5, Height: barHeight}
	_ = fillRoundRect(canvas, h.dot, bar, 3)

	// 状态圆点 + 光晕。
	dotCX := b.X + 52
	dotCY := b.Y + 42
	_ = fillCircle(canvas, tint(h.dot, 0.78),
		walk.Rectangle{X: dotCX - 8, Y: dotCY - 8, Width: 16, Height: 16})
	_ = fillCircle(canvas, h.dot,
		walk.Rectangle{X: dotCX - 4, Y: dotCY - 4, Width: 8, Height: 8})

	textX := b.X + 74
	rightW := 258
	rightX := b.X + b.Width - rightW - 26

	// 左侧：状态大标题 + 两行说明。
	_ = drawText(canvas, h.status, f.status, h.textColor, walk.Rectangle{
		X: textX, Y: b.Y + 14, Width: rightX - textX - 8, Height: 32,
	}, walk.TextSingleLine|walk.TextVCenter|walk.TextLeft|walk.TextEndEllipsis)
	_ = drawText(canvas, h.detail1, f.smallBo, colorText, walk.Rectangle{
		X: textX, Y: b.Y + 50, Width: rightX - textX - 8, Height: 16,
	}, walk.TextSingleLine|walk.TextVCenter|walk.TextLeft|walk.TextEndEllipsis)
	_ = drawText(canvas, h.detail2, f.small, colorSubText, walk.Rectangle{
		X: textX, Y: b.Y + 70, Width: rightX - textX - 8, Height: 16,
	}, walk.TextSingleLine|walk.TextVCenter|walk.TextLeft|walk.TextEndEllipsis)

	// 右侧：连接时长（大号等宽）+ 最近握手 / 流量。
	_ = drawText(canvas, "连接时长", f.title, colorFaint, walk.Rectangle{
		X: rightX, Y: b.Y + 10, Width: rightW, Height: 14,
	}, walk.TextSingleLine|walk.TextVCenter|walk.TextRight)
	_ = drawText(canvas, h.uptime, f.uptime, colorText, walk.Rectangle{
		X: rightX, Y: b.Y + 26, Width: rightW, Height: 26,
	}, walk.TextSingleLine|walk.TextVCenter|walk.TextRight)
	_ = drawText(canvas, h.handshake, f.small, colorSubText, walk.Rectangle{
		X: rightX, Y: b.Y + 56, Width: rightW, Height: 16,
	}, walk.TextSingleLine|walk.TextVCenter|walk.TextRight|walk.TextEndEllipsis)
	_ = drawText(canvas, h.traffic, f.small, colorSubText, walk.Rectangle{
		X: rightX, Y: b.Y + 74, Width: rightW, Height: 16,
	}, walk.TextSingleLine|walk.TextVCenter|walk.TextRight|walk.TextEndEllipsis)

	return nil
}

// statusDotColor 返回当前状态对应的主色。
func statusDotColor(st daemon.Status) walk.Color {
	switch {
	case st.Connecting:
		return colorWarn
	case st.Connected && st.Probe.State == "suspect":
		return colorError
	case st.Connected && st.HandshakeAgeSeconds < 0:
		return colorWarn
	case st.Connected:
		return colorOK
	default:
		return colorIdle
	}
}

// statusCardText 返回横幅上的状态标题。
func statusCardText(st daemon.Status) string {
	switch {
	case st.Connecting:
		return "正在连接…"
	case st.Connected && st.Probe.State == "suspect":
		return "连接异常，正在自愈"
	case st.Connected && st.HandshakeAgeSeconds < 0:
		return "已连接，等待握手"
	case st.Connected:
		return "已连接"
	default:
		return "未连接"
	}
}

// statusUptime 返回本次连接时长文本。
func statusUptime(st daemon.Status) string {
	if !st.Connected || st.SinceUnix <= 0 {
		return "--:--:--"
	}
	d := time.Since(time.Unix(st.SinceUnix, 0))
	if d < 0 {
		d = 0
	}
	secs := int64(d.Seconds())
	h, m, s := secs/3600, (secs%3600)/60, secs%60
	if h >= 24 {
		return fmt.Sprintf("%d 天 %02d:%02d:%02d", h/24, h%24, m, s)
	}
	return fmt.Sprintf("%02d:%02d:%02d", h, m, s)
}

// shortHandshakeText 返回「最近握手」的简短文本。
func shortHandshakeText(st daemon.Status) string {
	if !st.Connected {
		return "—"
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

// ------------------------------- 指标磁贴 -------------------------------

// demoStatus 只在设置环境变量 HOMING_UI_DEMO=1 时用于界面截图演示，
// 返回一份「已连接」的假状态（连接时长会随刷新走动），不影响真实隧道逻辑。
func demoStatus() daemon.Status {
	now := time.Now()
	if demoStart.IsZero() {
		demoStart = now.Add(-(2*time.Hour + 13*time.Minute + 42*time.Second))
	}
	var st daemon.Status
	st.Connected = true
	st.ProfileName = "测试网关 · 局域网直连"
	st.Backend = "userspace"
	st.Endpoint = "192.168.9.22:51820"
	st.SinceUnix = demoStart.Unix()
	st.LatestHandshakeUnix = now.Add(-3 * time.Second).Unix()
	st.HandshakeAgeSeconds = 3
	st.RxBytes = 18452301
	st.TxBytes = 3120455
	st.Probe = daemon.ProbeStatus{
		Enabled: true, State: "active", IntervalSeconds: 10, Failures: 1, Note: "最近一次 8ms",
	}
	st.Discovery = daemon.DiscoveryStatus{
		Enabled: true, Record: "_homing.example.com", AutoFollow: true,
		V4: "120.231.135.156:37647", V6: "[2408:8207::1]:51820", Source: "dns",
	}
	st.Network = daemon.NetworkStatus{
		HasDefault: true, LastSummary: "物理网卡 2 个：mihomo、以太网 2",
		RebuildCount: 1, LastChangeUnix: now.Add(-15 * time.Minute).Unix(),
		LastRebuildCause: "network-change",
	}
	st.SelfProxyNote = "已开启（HTTP 代理 10.0.0.1:7890）"
	return st
}

// demoStart 是演示模式的连接起始时间（让「连接时长」每次刷新递增）。
var demoStart time.Time


type statTile struct {
	title string
	value string
	sub   string
	color walk.Color
}

// statBoard 是状态横幅下方的四张指标磁贴（自绘）。
type statBoard struct {
	cw    *walk.CustomWidget
	fonts *uiFonts
	tiles [4]statTile
}

// set 更新磁贴内容；内容没变时返回 false（不重绘，避免周期性闪烁）。
func (s *statBoard) set(st daemon.Status, proxyNote string) bool {
	probeValue, probeColor := probeShort(st)
	probeSub := "—"
	if st.Connected {
		probeSub = fmt.Sprintf("间隔 %ds · 失败阈值 %d", st.Probe.IntervalSeconds, st.Probe.Failures)
		if st.Probe.Note != "" {
			probeSub = st.Probe.Note
		}
	}

	discValue, discSub := discoveryShort(st)

	proxyValue, proxyColor := "未查询", colorSubText
	switch {
	case containsAny(proxyNote, "未授权", "不允许"):
		proxyValue, proxyColor = "未授权", colorFaint
	case containsAny(proxyNote, "已开启", "开启"):
		proxyValue, proxyColor = "已开启", colorOK
	case containsAny(proxyNote, "已关闭", "关闭"):
		proxyValue, proxyColor = "已关闭", colorSubText
	default:
		if n := trimToRunes(proxyNote, 10); n != "" {
			proxyValue = n
		}
	}

	netValue, netSub, netColor := networkShort(st)

	next := [4]statTile{
		{title: "探针", value: probeValue, sub: probeSub, color: probeColor},
		{title: "公告板", value: discValue, sub: discSub, color: colorText},
		{title: "代理出口", value: proxyValue, sub: "经隧道访问 10.8.0.1:51822", color: proxyColor},
		{title: "物理网络", value: netValue, sub: netSub, color: netColor},
	}
	if next == s.tiles {
		return false
	}
	s.tiles = next
	if s.cw != nil {
		s.cw.Invalidate()
	}
	return true
}

func (s *statBoard) paint(canvas *walk.Canvas, update walk.Rectangle) error {
	b := customWidgetBounds(s.cw)
	if debugPaint {
		fmt.Fprintf(os.Stderr, "DEBUG tiles paint: bounds=%+v\n", b)
	}
	if b.Width <= 8 || b.Height <= 8 {
		return nil
	}
	f := s.fonts
	if f == nil {
		f = newUIFonts()
	}
	// PaintNoErase：先铺满页面底色（磁贴之间的间隙），避免残影。
	if err := fillRect(canvas, colorPageBG, b); err != nil {
		return err
	}
	const gap = 12
	tileW := (b.Width - gap*3) / 4
	if tileW < 40 {
		return nil
	}
	for i := range s.tiles {
		t := s.tiles[i]
		tile := walk.Rectangle{X: b.X + i*(tileW+gap), Y: b.Y, Width: tileW, Height: b.Height}
		if err := paintCard(canvas, tile, colorCard, colorCardEdge, 12); err != nil {
			return err
		}
		innerX := tile.X + 16
		innerW := tile.Width - 32
		if innerW < 20 {
			innerW = tile.Width - 8
			innerX = tile.X + 4
		}
		_ = drawText(canvas, t.title, f.title, colorFaint, walk.Rectangle{
			X: innerX, Y: tile.Y + 11, Width: innerW, Height: 16,
		}, walk.TextSingleLine|walk.TextVCenter|walk.TextLeft)
		_ = drawText(canvas, t.value, f.value, t.color, walk.Rectangle{
			X: innerX, Y: tile.Y + 28, Width: innerW, Height: 24,
		}, walk.TextSingleLine|walk.TextVCenter|walk.TextLeft|walk.TextEndEllipsis)
		_ = drawText(canvas, t.sub, f.small, colorSubText, walk.Rectangle{
			X: innerX, Y: tile.Y + 53, Width: innerW, Height: 18,
		}, walk.TextSingleLine|walk.TextVCenter|walk.TextLeft|walk.TextEndEllipsis)
	}
	return nil
}

func probeShort(st daemon.Status) (string, walk.Color) {
	if !st.Connected {
		return "—", colorSubText
	}
	switch st.Probe.State {
	case "active":
		return "活跃", colorOK
	case "idle":
		return "空闲", colorSubText
	case "suspect":
		return "疑似故障", colorError
	case "off":
		return "已关闭", colorFaint
	default:
		return textOr(st.Probe.State, "—"), colorSubText
	}
}

func discoveryShort(st daemon.Status) (string, string) {
	d := st.Discovery
	if !d.Enabled {
		return "未启用", "当前配置未开启公告板跟随"
	}
	value := textOr(d.Record, "已启用")
	sub := "v4 " + textOr(d.V4, "—")
	if d.V6 != "" {
		sub += " · v6 已就绪"
	}
	if d.Fetching {
		value = "查询中…"
	}
	if d.LastErr != "" {
		sub = "上次失败：" + trimToRunes(d.LastErr, 20)
	}
	return trimToRunes(value, 18), sub
}

func networkShort(st daemon.Status) (string, string, walk.Color) {
	n := st.Network
	// 未连接且还没采集过网络：显示待命，避免误报「无默认路由」。
	if !st.Connected && !n.PendingRebuild && n.LastChangeUnix == 0 && n.LastSummary == "" && !n.HasDefault {
		return "待命", "连接后自动检测物理网络", colorSubText
	}
	value, color := "未采集", colorSubText
	switch {
	case n.PendingRebuild:
		value, color = "等待重建", colorWarn
	case !n.HasDefault && !st.Connected:
		value, color = "无默认路由", colorWarn
	case n.RebuildCount > 0:
		value, color = fmt.Sprintf("已重建 %d 次", n.RebuildCount), colorOK
	case st.Connected:
		value, color = "正常", colorOK
	}
	sub := textOr(trimToRunes(n.LastSummary, 24), "—")
	if n.LastChangeUnix > 0 {
		sub = "上次换网 " + time.Unix(n.LastChangeUnix, 0).Format("15:04:05")
	}
	return value, sub, color
}

// ------------------------------- 文本小工具 -------------------------------

func trimToRunes(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	if max <= 1 {
		return string(r[:max])
	}
	return string(r[:max-1]) + "…"
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if sub != "" && len(s) >= len(sub) {
			for i := 0; i+len(sub) <= len(s); i++ {
				if s[i:i+len(sub)] == sub {
					return true
				}
			}
		}
	}
	return false
}
