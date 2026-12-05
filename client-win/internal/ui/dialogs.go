//go:build windows

package ui

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/lxn/walk"
	"github.com/lxn/walk/declarative"

	"homing/client-win/internal/app"
	"homing/client-win/internal/profile"
	"homing/client-win/internal/tunnel"
)

// onImportFile 从文件导入配置（JSON / .conf / .txt）。
func (m *Main) onImportFile() {
	fd := &walk.FileDialog{
		Title:       "选择要导入的归途配置",
		Filter:      "配置文件 (*.json;*.conf;*.txt)|*.json;*.conf;*.txt|JSON 配置 (*.json)|*.json|WireGuard 配置 (*.conf)|*.conf|所有文件 (*.*)|*.*",
		FilterIndex: 1,
	}
	accepted, err := fd.ShowOpen(m.mw)
	if err != nil {
		walk.MsgBox(m.mw, "打开文件失败", err.Error(), walk.MsgBoxIconError)
		return
	}
	if !accepted {
		return
	}
	data, err := os.ReadFile(fd.FilePath)
	if err != nil {
		walk.MsgBox(m.mw, "读取文件失败", err.Error(), walk.MsgBoxIconError)
		return
	}
	if len(data) > 1<<20 {
		walk.MsgBox(m.mw, "导入失败", "配置文件超过 1MB，请确认文件是否正确。", walk.MsgBoxIconError)
		return
	}
	m.runImport(string(data))
}

// onImportPaste 粘贴导入配置。
func (m *Main) onImportPaste() {
	raw, ok := m.promptMultiline("粘贴导入配置", "把管理台下载的 JSON 或 WireGuard .conf 粘贴到这里：", "")
	if !ok {
		return
	}
	m.runImport(raw)
}

// runImport 校验并保存配置，成功后提示。
func (m *Main) runImport(raw string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return
	}
	p, err := profile.Parse([]byte(raw))
	if err != nil {
		walk.MsgBox(m.mw, "导入失败", err.Error(), walk.MsgBoxIconError)
		return
	}
	saved, err := m.ctrl.ImportRaw(raw, "")
	if err != nil {
		walk.MsgBox(m.mw, "导入失败", err.Error(), walk.MsgBoxIconError)
		return
	}
	m.refresh()
	walk.MsgBox(m.mw, "导入成功",
		fmt.Sprintf("已保存配置「%s」\r\n%s\r\n\r\n选中它并点「连接」即可。", saved.Name, p.Summary()),
		walk.MsgBoxIconInformation)
}

// onEdit 编辑当前选中配置的原文（JSON / .conf）。
func (m *Main) onEdit() {
	id := m.selectedProfileID()
	if id == "" {
		walk.MsgBox(m.mw, "编辑配置", "请先选择一份配置。", walk.MsgBoxIconInformation)
		return
	}
	current := ""
	name := ""
	for _, p := range m.ctrl.Profiles() {
		if p.ID == id {
			current = p.Raw
			name = p.Name
			break
		}
	}
	raw, ok := m.promptMultiline("编辑配置「"+name+"」",
		"修改后点「保存」；保存的是配置原文（下次连接 / 强制重建时生效）：", current)
	if !ok {
		return
	}
	if strings.TrimSpace(raw) == "" {
		return
	}
	if _, err := profile.Parse([]byte(raw)); err != nil {
		walk.MsgBox(m.mw, "配置无效", err.Error(), walk.MsgBoxIconError)
		return
	}
	if err := m.ctrl.UpdateRaw(id, raw); err != nil {
		walk.MsgBox(m.mw, "保存失败", err.Error(), walk.MsgBoxIconError)
		return
	}
	m.refresh()
	walk.MsgBox(m.mw, "保存成功", "配置已更新：\r\n"+name+"\r\n\r\n如果当前正在使用该配置，请点「强制重建」使其生效。",
		walk.MsgBoxIconInformation)
}

// onRename 重命名当前选中配置。
func (m *Main) onRename() {
	id := m.selectedProfileID()
	if id == "" {
		walk.MsgBox(m.mw, "重命名", "请先选择一份配置。", walk.MsgBoxIconInformation)
		return
	}
	current := ""
	for _, p := range m.ctrl.Profiles() {
		if p.ID == id {
			current = p.Name
			break
		}
	}
	name, ok := m.promptText("重命名配置", "新的显示名称：", current)
	if !ok || strings.TrimSpace(name) == "" {
		return
	}
	if err := m.ctrl.RenameProfile(id, name); err != nil {
		walk.MsgBox(m.mw, "重命名失败", err.Error(), walk.MsgBoxIconError)
		return
	}
	m.refresh()
}

// onDelete 删除当前选中配置。
func (m *Main) onDelete() {
	id := m.selectedProfileID()
	if id == "" {
		walk.MsgBox(m.mw, "删除配置", "请先选择一份配置。", walk.MsgBoxIconInformation)
		return
	}
	name := ""
	for _, p := range m.ctrl.Profiles() {
		if p.ID == id {
			name = p.Name
			break
		}
	}
	if walk.MsgBox(m.mw, "删除配置", fmt.Sprintf("确定删除配置「%s」吗？", name), walk.MsgBoxYesNo|walk.MsgBoxIconQuestion) != msgBoxYes {
		return
	}
	if err := m.ctrl.DeleteProfile(id); err != nil {
		walk.MsgBox(m.mw, "删除失败", err.Error(), walk.MsgBoxIconError)
		return
	}
	m.refresh()
}

// onExportLog 导出日志文件。
func (m *Main) onExportLog() {
	defaultName := "homing-log-" + time.Now().Format("20060102-150405") + ".txt"
	fd := &walk.FileDialog{
		Title:       "导出运行日志",
		Filter:      "文本文件 (*.txt;*.log)|*.txt;*.log|所有文件 (*.*)|*.*",
		FilterIndex: 1,
		FilePath:    filepath.Join(m.ctrl.Store().Dir(), "logs", defaultName),
	}
	accepted, err := fd.ShowSave(m.mw)
	if err != nil {
		walk.MsgBox(m.mw, "导出日志失败", err.Error(), walk.MsgBoxIconError)
		return
	}
	if !accepted {
		return
	}
	if err := m.ctrl.ExportLog(fd.FilePath); err != nil {
		walk.MsgBox(m.mw, "导出日志失败", err.Error(), walk.MsgBoxIconError)
		return
	}
	walk.MsgBox(m.mw, "导出日志成功", "日志已导出到：\r\n"+fd.FilePath, walk.MsgBoxIconInformation)
}

// onSettings 设置对话框：开机自启等。
func (m *Main) onSettings() {
	var dlg *walk.Dialog
	var cb *walk.CheckBox
	autoStart := m.ctrl.AutoStartEnabled()
	dataDir := m.ctrl.Store().Dir()
	desc := declarative.Dialog{
		AssignTo: &dlg,
		Title:    "设置",
		Size:     declarative.Size{Width: 620, Height: 260},
		Layout:   declarative.VBox{Margins: declarative.Margins{Left: 14, Top: 14, Right: 14, Bottom: 14}},
		Children: []declarative.Widget{
			declarative.CheckBox{
				AssignTo: &cb,
				Text:     "开机自启（登录后以管理员权限自动启动，不弹 UAC）",
				Checked:  autoStart,
			},
			declarative.Label{Text: "数据目录：" + dataDir, EllipsisMode: declarative.EllipsisEnd},
			declarative.Label{Text: "提示：删除 %ProgramData%\\Homing 目录即可完全清理本地配置与日志（需先退出本程序）。"},
			declarative.Composite{
				Layout: declarative.HBox{},
				Children: []declarative.Widget{
					declarative.PushButton{Text: "打开数据目录", OnClicked: func() { openDir(dataDir) }},
					declarative.PushButton{Text: "导出日志…", OnClicked: func() { m.onExportLog() }},
					declarative.HSpacer{},
					declarative.PushButton{Text: "确定", OnClicked: func() { dlg.Close(1) }},
					declarative.PushButton{Text: "取消", OnClicked: func() { dlg.Close(0) }},
				},
			},
		},
	}
	if err := desc.Create(m.mw); err != nil {
		walk.MsgBox(m.mw, "设置", err.Error(), walk.MsgBoxIconError)
		return
	}
	if dlg.Run() != 1 {
		return
	}
	enabled := cb.Checked()
	if enabled != autoStart {
		m.runAsync("设置开机自启失败", func() error { return m.ctrl.SetAutoStart(enabled) })
	}
	m.refresh()
}

// onAbout 关于对话框（诊断信息）。
func (m *Main) onAbout() {
	var sb strings.Builder
	fmt.Fprintf(&sb, "%s %s（Windows 客户端）\r\n\r\n", app.AppName, app.Version)
	fmt.Fprintf(&sb, "隧道后端：用户态 WireGuard + Wintun\r\n")
	fmt.Fprintf(&sb, "虚拟网卡：%s\r\n", tunnel.IfaceName)
	fmt.Fprintf(&sb, "数据目录：%s\r\n\r\n", m.ctrl.Store().Dir())
	if ver, path, err := tunnel.CheckWintun(); err == nil {
		fmt.Fprintf(&sb, "wintun.dll：%s\r\n%s\r\n", ver, path)
	} else {
		fmt.Fprintf(&sb, "wintun.dll：不可用\r\n%s\r\n", err.Error())
	}
	profiles := m.ctrl.Profiles()
	fmt.Fprintf(&sb, "本地配置：%d 份\r\n", len(profiles))
	fmt.Fprintf(&sb, "\r\n命令行诊断：homing-win-console.exe --selftest")
	walk.MsgBox(m.mw, "关于 "+app.AppName, sb.String(), walk.MsgBoxIconInformation)
}

// promptText 单行文本输入对话框。
func (m *Main) promptText(title, label, initial string) (string, bool) {
	var dlg *walk.Dialog
	var le *walk.LineEdit
	result := ""
	desc := declarative.Dialog{
		AssignTo: &dlg,
		Title:    title,
		Size:     declarative.Size{Width: 480, Height: 160},
		Layout:   declarative.VBox{Margins: declarative.Margins{Left: 14, Top: 14, Right: 14, Bottom: 14}},
		Children: []declarative.Widget{
			declarative.Label{Text: label},
			declarative.LineEdit{AssignTo: &le, Text: initial},
			declarative.Composite{
				Layout: declarative.HBox{},
				Children: []declarative.Widget{
					declarative.HSpacer{},
					declarative.PushButton{Text: "确定", OnClicked: func() { result = le.Text(); dlg.Close(1) }},
					declarative.PushButton{Text: "取消", OnClicked: func() { dlg.Close(0) }},
				},
			},
		},
	}
	if err := desc.Create(m.mw); err != nil {
		walk.MsgBox(m.mw, title, err.Error(), walk.MsgBoxIconError)
		return "", false
	}
	if dlg.Run() != 1 {
		return "", false
	}
	return result, true
}

// promptMultiline 多行文本输入对话框（粘贴导入）。
func (m *Main) promptMultiline(title, label, initial string) (string, bool) {
	var dlg *walk.Dialog
	var te *walk.TextEdit
	result := ""
	desc := declarative.Dialog{
		AssignTo: &dlg,
		Title:    title,
		Size:     declarative.Size{Width: 680, Height: 480},
		Layout:   declarative.VBox{Margins: declarative.Margins{Left: 14, Top: 14, Right: 14, Bottom: 14}},
		Children: []declarative.Widget{
			declarative.Label{Text: label},
			declarative.TextEdit{
				AssignTo:      &te,
				VScroll:       true,
				Text:          initial,
				Font:          declarative.Font{Family: "Consolas", PointSize: 9},
				MinSize:       declarative.Size{Height: 300},
				StretchFactor: 1,
			},
			declarative.Composite{
				Layout: declarative.HBox{},
				Children: []declarative.Widget{
					declarative.HSpacer{},
					declarative.PushButton{Text: "导入", OnClicked: func() { result = te.Text(); dlg.Close(1) }},
					declarative.PushButton{Text: "取消", OnClicked: func() { dlg.Close(0) }},
				},
			},
		},
	}
	if err := desc.Create(m.mw); err != nil {
		walk.MsgBox(m.mw, title, err.Error(), walk.MsgBoxIconError)
		return "", false
	}
	if dlg.Run() != 1 {
		return "", false
	}
	return result, true
}

// openDir 用资源管理器打开目录。
func openDir(dir string) {
	if strings.TrimSpace(dir) == "" {
		return
	}
	cmd := exec.Command("explorer", dir)
	_ = cmd.Start()
}
