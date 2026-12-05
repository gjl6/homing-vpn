//go:build windows

package app

import (
	"fmt"
	"os"
	"strings"

	"golang.org/x/sys/windows"
)

// IsElevated 判断当前进程是否以管理员权限运行。
func IsElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

// RelaunchElevated 用 UAC 提权重新拉起本程序，并带上原有参数；调用方随后应退出。
// 用户拒绝 UAC 时返回错误。
func RelaunchElevated() error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("获取自身路径失败: %w", err)
	}
	args := buildArgs(os.Args[1:])
	cwd, _ := os.Getwd()
	verb := windows.StringToUTF16Ptr("runas")
	file := windows.StringToUTF16Ptr(exe)
	var argsPtr *uint16
	if args != "" {
		argsPtr = windows.StringToUTF16Ptr(args)
	}
	var cwdPtr *uint16
	if cwd != "" {
		cwdPtr = windows.StringToUTF16Ptr(cwd)
	}
	if err := windows.ShellExecute(0, verb, file, argsPtr, cwdPtr, windows.SW_SHOWNORMAL); err != nil {
		return fmt.Errorf("请求管理员权限失败（用户拒绝 UAC 或系统限制）: %w", err)
	}
	return nil
}

// buildArgs 把参数列表拼成命令行字符串（带空格/引号的参数加引号）。
func buildArgs(args []string) string {
	parts := make([]string, 0, len(args))
	for _, a := range args {
		if a == "" || strings.ContainsAny(a, " \t\"") {
			parts = append(parts, `"`+strings.ReplaceAll(a, `"`, `\"`)+`"`)
		} else {
			parts = append(parts, a)
		}
	}
	return strings.Join(parts, " ")
}

// MessageBox 简单弹窗（GUI 与诊断都用）。
func MessageBox(title, text string, flags uint32) {
	textPtr := windows.StringToUTF16Ptr(text)
	titlePtr := windows.StringToUTF16Ptr(title)
	_, _ = windows.MessageBox(0, textPtr, titlePtr, flags)
}

// MessageBoxFlags 常用弹窗样式。
const (
	MsgBoxOKOnly          = 0x00000000
	MsgBoxYesNo           = 0x00000004
	MsgBoxIconError       = 0x00000010
	MsgBoxIconQuestion    = 0x00000020
	MsgBoxIconWarning     = 0x00000030
	MsgBoxIconInfo        = 0x00000040
	MsgBoxIconInformation = 0x00000040
	MsgBoxYes             = 6
	MsgBoxNo              = 7
)
