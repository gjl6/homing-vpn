//go:build windows

package tunnel

import (
	"fmt"
	"strings"

	"homing/client-win/internal/profile"
)

// uapiConfig 生成 wireguard-go 的 UAPI 配置文本。
//
// Windows 说明：
//   - listen_port=0：让系统分配一个随机 UDP 源端口（打洞需要）；
//   - 不写 fwmark：Linux 策略路由专用，Windows 上无意义；
//   - endpoint 必须是已解析的 ip:port（wireguard-go 不做 DNS 解析）。
func uapiConfig(p *profile.Profile, resolvedEndpoints []string) string {
	var sb strings.Builder
	if p == nil {
		return ""
	}
	if privHex, err := keyHex(p.PrivateKey); err == nil {
		sb.WriteString("private_key=" + privHex + "\n")
	}
	sb.WriteString("listen_port=0\n")
	sb.WriteString("replace_peers=true\n")
	for i, peer := range p.Peers {
		pubHex, err := keyHex(peer.PublicKey)
		if err != nil {
			continue
		}
		sb.WriteString("public_key=" + pubHex + "\n")
		if peer.PresharedKey != "" {
			if pskHex, err := keyHex(peer.PresharedKey); err == nil {
				sb.WriteString("preshared_key=" + pskHex + "\n")
			}
		}
		if i < len(resolvedEndpoints) && strings.TrimSpace(resolvedEndpoints[i]) != "" {
			sb.WriteString("endpoint=" + resolvedEndpoints[i] + "\n")
		}
		if peer.PersistentKeepalive > 0 {
			sb.WriteString(fmt.Sprintf("persistent_keepalive_interval=%d\n", peer.PersistentKeepalive))
		}
		for _, cidr := range peer.AllowedIPs {
			sb.WriteString("allowed_ip=" + cidr + "\n")
		}
	}
	return sb.String()
}
