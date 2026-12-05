//go:build windows

package app

import (
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unicode/utf16"

	"homing/client-win/internal/store"
)

// AutoStartTaskExists 查询开机自启计划任务是否存在（诊断 / 设置界面用）。
func AutoStartTaskExists() bool { return autoStartTaskExists() }

// autoStartTaskExists 查询计划任务是否存在。
func autoStartTaskExists() bool {
	cmd := exec.Command("schtasks", "/Query", "/TN", AutoStartTaskName)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	return cmd.Run() == nil
}

// setAutoStartTask 创建 / 删除「登录时以管理员权限启动」的计划任务。
//
// 用 XML 而不是 /TR 参数：安装路径可能带空格或中文，XML 里 <Command> 能原样表达；
// <RunLevel>HighestAvailable</RunLevel> 等价于 /RL HIGHEST（登录后静默提权，不再弹 UAC）。
func setAutoStartTask(enabled bool) error {
	if !enabled {
		cmd := exec.Command("schtasks", "/Delete", "/TN", AutoStartTaskName, "/F")
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
		out, err := cmd.CombinedOutput()
		if err != nil {
			// 任务本来就不存在：视为成功（schtasks 输出是本地化的，不解析文本）。
			if !autoStartTaskExists() {
				return nil
			}
			return fmt.Errorf("删除计划任务失败: %v: %s", err, strings.TrimSpace(string(out)))
		}
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("获取程序路径失败: %w", err)
	}
	dir := store.DefaultDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	xmlPath := filepath.Join(dir, "autostart-task.xml")
	if err := writeUTF16File(xmlPath, buildTaskXML(exe)); err != nil {
		return fmt.Errorf("写计划任务定义失败: %w", err)
	}
	defer os.Remove(xmlPath)
	cmd := exec.Command("schtasks", "/Create", "/TN", AutoStartTaskName, "/XML", xmlPath, "/F")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("创建计划任务失败: %v: %s", err, strings.TrimSpace(utf16ToUTF8Safe(string(out))))
	}
	return nil
}

// buildTaskXML 生成计划任务 XML：登录触发 + 最高权限。
func buildTaskXML(exePath string) string {
	exe := xmlEscape(exePath)
	return `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>归途 Homing VPN 客户端（登录时自动启动）</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>` + exe + `</Command>
    </Exec>
  </Actions>
</Task>
`
}

// xmlEscape 转义 XML 特殊字符。
func xmlEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;")
	return r.Replace(s)
}

// writeUTF16File 写 UTF-16LE（带 BOM）文件；schtasks /XML 要求 Unicode 编码。
func writeUTF16File(path, text string) error {
	runes := utf16.Encode([]rune(text))
	buf := make([]byte, 2+len(runes)*2)
	buf[0] = 0xFF
	buf[1] = 0xFE
	for i, r := range runes {
		binary.LittleEndian.PutUint16(buf[2+i*2:], r)
	}
	return os.WriteFile(path, buf, 0o644)
}

// utf16ToUTF8Safe 处理 schtasks 可能返回的 UTF-16 或本地编码输出。
func utf16ToUTF8Safe(s string) string {
	if len(s) >= 2 && s[0] == 0xFF && s[1] == 0xFE {
		u := make([]uint16, 0, (len(s)-2)/2)
		for i := 2; i+1 < len(s); i += 2 {
			u = append(u, binary.LittleEndian.Uint16([]byte(s[i:i+2])))
		}
		return string(utf16.Decode(u))
	}
	return s
}
