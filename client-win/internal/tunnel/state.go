//go:build windows

package tunnel

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"homing/client-win/internal/netcfg"
)

// persistedState 是隧道建立成功后落盘的「清理计划」：
// 进程被强杀 / 蓝屏时，Windows 会保留物理网卡上的端点旁路路由，
// 下次启动据此幂等清理，避免残留一条指向旧网关的 /32 路由。
type persistedState struct {
	Iface   string       `json:"iface"`
	Cleanup []netcfg.Cmd `json:"cleanup"`
	SavedAt int64        `json:"savedAt"`
	Version string       `json:"version,omitempty"`
}

// StatePath 返回状态文件路径。
func StatePath(dir string) string {
	return filepath.Join(dir, StateFileName)
}

// writeState 原子写状态文件。
func writeState(dir string, st *persistedState) error {
	if dir == "" || st == nil {
		return nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	path := StatePath(dir)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ReadState 读取状态文件（不存在时返回 nil, nil）。
func ReadState(dir string) (*persistedState, error) {
	if dir == "" {
		return nil, nil
	}
	data, err := os.ReadFile(StatePath(dir))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var st persistedState
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("状态文件损坏: %w", err)
	}
	return &st, nil
}

// CleanupStale 清理上次异常退出遗留的网络配置（幂等，不会删任何仍在使用的接口）。
// 返回给日志用的说明行。
func CleanupStale(dir string, runner netcfg.Runner) []string {
	st, err := ReadState(dir)
	if err != nil {
		return []string{"⚠ 读取上次残留状态失败: " + err.Error()}
	}
	if st == nil {
		return nil
	}
	var lines []string
	lines = append(lines, fmt.Sprintf("发现上次异常退出的网络配置残留（%s 保存，接口 %s），开始清理",
		time.Unix(st.SavedAt, 0).Format("2006-01-02 15:04:05"), st.Iface))
	if runner == nil {
		runner = netcfg.ExecRunner{}
	}
	critical, soft := netcfg.ExecPlan(runner, st.Cleanup)
	if critical != nil {
		lines = append(lines, "⚠ 清理残留网络配置未完全成功（可忽略，通常是被系统自动清掉）: "+critical.Error())
	}
	for _, se := range soft {
		_ = se
	}
	_ = os.Remove(StatePath(dir))
	lines = append(lines, "上次残留的网络配置已清理")
	return lines
}
