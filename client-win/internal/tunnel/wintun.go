//go:build windows

package tunnel

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.zx2c4.com/wintun"
)

// WintunDLLName 是 Wintun 驱动 DLL 文件名（与 wireguard-go 的 wintun 包一致）。
const WintunDLLName = "wintun.dll"

// WintunSearchPaths 返回客户端会查找 wintun.dll 的位置：
// wintun 的 Go 绑定只从「exe 所在目录」和「System32」加载，这里同时把当前目录列出便于诊断。
func WintunSearchPaths() []string {
	var paths []string
	if exe, err := os.Executable(); err == nil {
		paths = append(paths, filepath.Join(filepath.Dir(exe), WintunDLLName))
	}
	if wd, err := os.Getwd(); err == nil {
		paths = append(paths, filepath.Join(wd, WintunDLLName))
	}
	if sd := os.Getenv("SystemRoot"); sd != "" {
		paths = append(paths, filepath.Join(sd, "System32", WintunDLLName))
	}
	return paths
}

// WintunDLLPath 返回第一个存在的 wintun.dll 路径（找不到返回空串）。
func WintunDLLPath() (string, bool) {
	for _, p := range WintunSearchPaths() {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p, true
		}
	}
	return "", false
}

// CheckWintun 检查 wintun.dll 是否可用并返回其版本。
// 不需要管理员权限（只加载 DLL 读取版本资源，不创建适配器）。
func CheckWintun() (version, path string, err error) {
	path, found := WintunDLLPath()
	if !found {
		return "", "", fmt.Errorf("找不到 %s（已查找：%s）", WintunDLLName, strings.Join(WintunSearchPaths(), "；"))
	}
	// wintun.Version() 加载 DLL 并读版本资源；DLL 损坏 / 架构不符 / 版本过老时返回 "unknown"。
	version = wintun.Version()
	if version == "" || version == "unknown" {
		return "", path, fmt.Errorf("%s 已找到（%s）但加载失败：可能架构不符、被安全软件拦截或版本过老（需要 0.14.1+）", WintunDLLName, path)
	}
	return version, path, nil
}
