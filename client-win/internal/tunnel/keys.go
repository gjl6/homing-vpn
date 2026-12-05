//go:build windows

package tunnel

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
)

// KeyLen 是 WireGuard 密钥的字节长度（Curve25519）。
const KeyLen = 32

// parseKey 解析 base64 编码的 WireGuard 密钥（32 字节）。
// 不依赖 wgctrl：Windows 上只需要把 base64 转成 UAPI 用的十六进制。
func parseKey(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("不是合法的 base64 密钥: %w", err)
	}
	if len(raw) != KeyLen {
		return nil, fmt.Errorf("密钥长度不对（%d 字节，应为 %d）", len(raw), KeyLen)
	}
	return raw, nil
}

// keyHex 把 base64 密钥转成 UAPI 配置里使用的十六进制小写串。
func keyHex(s string) (string, error) {
	raw, err := parseKey(s)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}
