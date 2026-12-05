package main

// 内核 WireGuard 设备期望状态与最小修补。
//
// 设计原则（对应自愈规格 4.1）：
//   - 每轮 reconcile 都从内核读取设备真实状态，与 data 中的期望状态做 diff；
//   - 只有私钥/端口/peer(PSK、allowedIPs、keepalive) 真正漂移时才下发 wgtypes.Config；
//   - 已有 peer 用 UpdateOnly 修补，缺失 peer 用 ReplaceAllowedIPs 新增，多余 peer 用 Remove 删除；
//   - 只有接口被 ensureLink 新建/重建时才全量 configureDevice（ReplacePeers 会重置会话）。

import (
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// errWGClientUnavailable 表示无法创建 wgctrl 客户端（运行环境问题，如缺少权限/驱动），
// 这种错误重建接口没有意义，调用方不应据此触发接口重建。
var errWGClientUnavailable = errors.New("wgctrl 客户端不可用")

// peerExpect 是期望下发到内核的单个 peer 状态。
type peerExpect struct {
	PublicKey    wgtypes.Key
	PresharedKey wgtypes.Key // 零值表示不使用 PSK
	AllowedIPs   []net.IPNet // IPv4/32 + IPv6/128，已规范化
	Keepalive    time.Duration
}

// deviceExpect 是期望的 WireGuard 设备状态（数据来自 core.json）。
type deviceExpect struct {
	PrivateKey wgtypes.Key
	ListenPort int
	Peers      map[string]peerExpect // key = base64 公钥
}

// buildDeviceExpect 根据数据快照构建期望状态；problems 返回无法解析的配置项说明，
// 这些客户端会被跳过而不是让整轮校准失败。
func buildDeviceExpect(snap coreSnapshot) (deviceExpect, []string) {
	exp := deviceExpect{ListenPort: snap.ListenPort, Peers: map[string]peerExpect{}}
	var problems []string
	if priv, err := wgtypes.ParseKey(snap.PrivateKey); err == nil {
		exp.PrivateKey = priv
	} else {
		problems = append(problems, "服务端私钥无效: "+err.Error())
	}
	for _, c := range snap.Clients {
		if !c.Enabled {
			continue
		}
		pub, err := wgtypes.ParseKey(c.PublicKey)
		if err != nil {
			problems = append(problems, fmt.Sprintf("客户端 %d（%s）公钥无效: %v", c.ID, c.Name, err))
			continue
		}
		p := peerExpect{PublicKey: pub, Keepalive: time.Duration(c.PersistentKeepalive) * time.Second}
		if c.PresharedKey != "" {
			if psk, err := wgtypes.ParseKey(c.PresharedKey); err == nil {
				p.PresharedKey = psk
			} else {
				problems = append(problems, fmt.Sprintf("客户端 %d（%s）PSK 无效: %v", c.ID, c.Name, err))
			}
		}
		if n, ok := clientAllowedIP(c.IPv4, 32); ok {
			p.AllowedIPs = append(p.AllowedIPs, n)
		} else {
			problems = append(problems, fmt.Sprintf("客户端 %d（%s）IPv4 无效: %q", c.ID, c.Name, c.IPv4))
		}
		if n, ok := clientAllowedIP(c.IPv6, 128); ok {
			p.AllowedIPs = append(p.AllowedIPs, n)
		} else {
			problems = append(problems, fmt.Sprintf("客户端 %d（%s）IPv6 无效: %q", c.ID, c.Name, c.IPv6))
		}
		exp.Peers[pub.String()] = p
	}
	return exp, problems
}

// clientAllowedIP 把客户端地址规范成 /32（IPv4）或 /128（IPv6）的网段。
func clientAllowedIP(ip string, ones int) (net.IPNet, bool) {
	ip = strings.TrimSpace(ip)
	if i := strings.IndexByte(ip, '/'); i >= 0 {
		ip = ip[:i]
	}
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return net.IPNet{}, false
	}
	bits := 128
	if parsed.To4() != nil {
		parsed = parsed.To4()
		bits = 32
	} else {
		parsed = parsed.To16()
	}
	if parsed == nil || ones <= 0 || ones > bits {
		return net.IPNet{}, false
	}
	return net.IPNet{IP: parsed, Mask: net.CIDRMask(ones, bits)}, true
}

// ipNetKey 返回网段的规范化字符串，用于集合比较（与顺序无关）。
func ipNetKey(n net.IPNet) string {
	ones, _ := n.Mask.Size()
	ip := n.IP
	if ip4 := ip.To4(); ip4 != nil {
		return fmt.Sprintf("%s/%d", ip4.String(), ones)
	}
	return fmt.Sprintf("%s/%d", ip.String(), ones)
}

func ipNetKeys(ips []net.IPNet) []string {
	keys := make([]string, 0, len(ips))
	for _, n := range ips {
		keys = append(keys, ipNetKey(n))
	}
	sort.Strings(keys)
	return keys
}

// sameIPNets 判断两组网段集合是否等价（忽略顺序）。
func sameIPNets(a, b []net.IPNet) bool {
	ka, kb := ipNetKeys(a), ipNetKeys(b)
	if len(ka) != len(kb) {
		return false
	}
	for i := range ka {
		if ka[i] != kb[i] {
			return false
		}
	}
	return true
}

func copyIPNets(in []net.IPNet) []net.IPNet {
	out := make([]net.IPNet, len(in))
	for i, n := range in {
		ip := make(net.IP, len(n.IP))
		copy(ip, n.IP)
		mask := make(net.IPMask, len(n.Mask))
		copy(mask, n.Mask)
		out[i] = net.IPNet{IP: ip, Mask: mask}
	}
	return out
}

// diffDevice 对比内核设备与期望状态，返回最小修补配置；changed=false 表示无需下发。
func diffDevice(dev *wgtypes.Device, exp deviceExpect) (wgtypes.Config, bool) {
	var cfg wgtypes.Config
	changed := false

	if dev.PrivateKey != exp.PrivateKey {
		priv := exp.PrivateKey
		cfg.PrivateKey = &priv
		changed = true
	}
	if dev.ListenPort != exp.ListenPort {
		port := exp.ListenPort
		cfg.ListenPort = &port
		changed = true
	}

	actual := make(map[string]wgtypes.Peer, len(dev.Peers))
	for _, p := range dev.Peers {
		actual[p.PublicKey.String()] = p
	}

	seen := make(map[string]bool, len(exp.Peers))
	for key, want := range exp.Peers {
		seen[key] = true
		got, exists := actual[key]
		if !exists {
			// 缺失的 peer：新增（ReplaceAllowedIPs 保证 allowedIPs 与期望一致）。
			pc := wgtypes.PeerConfig{
				PublicKey:         want.PublicKey,
				ReplaceAllowedIPs: true,
				AllowedIPs:        copyIPNets(want.AllowedIPs),
			}
			if want.PresharedKey != (wgtypes.Key{}) {
				psk := want.PresharedKey
				pc.PresharedKey = &psk
			}
			if want.Keepalive > 0 {
				ka := want.Keepalive
				pc.PersistentKeepaliveInterval = &ka
			}
			cfg.Peers = append(cfg.Peers, pc)
			changed = true
			continue
		}
		// 已有 peer：只修补有差异的字段，UpdateOnly 避免重建会话。
		pc := wgtypes.PeerConfig{PublicKey: want.PublicKey, UpdateOnly: true}
		peerChanged := false
		if got.PresharedKey != want.PresharedKey {
			psk := want.PresharedKey // 零值表示清除 PSK
			pc.PresharedKey = &psk
			peerChanged = true
		}
		if !sameIPNets(got.AllowedIPs, want.AllowedIPs) {
			pc.ReplaceAllowedIPs = true
			pc.AllowedIPs = copyIPNets(want.AllowedIPs)
			peerChanged = true
		}
		if got.PersistentKeepaliveInterval != want.Keepalive {
			ka := want.Keepalive // 0 表示关闭 keepalive
			pc.PersistentKeepaliveInterval = &ka
			peerChanged = true
		}
		if peerChanged {
			cfg.Peers = append(cfg.Peers, pc)
			changed = true
		}
	}

	// 内核里多余的 peer（客户端被删除/禁用）：删除。
	for key, got := range actual {
		if seen[key] {
			continue
		}
		cfg.Peers = append(cfg.Peers, wgtypes.PeerConfig{PublicKey: got.PublicKey, Remove: true})
		changed = true
	}

	return cfg, changed
}

// summarizeDevicePatch 用中文概括一次最小修补的内容，供日志使用。
func summarizeDevicePatch(cfg wgtypes.Config) string {
	var parts []string
	if cfg.PrivateKey != nil {
		parts = append(parts, "私钥")
	}
	if cfg.ListenPort != nil {
		parts = append(parts, fmt.Sprintf("端口=%d", *cfg.ListenPort))
	}
	add, update, remove := 0, 0, 0
	for _, p := range cfg.Peers {
		switch {
		case p.Remove:
			remove++
		case p.UpdateOnly:
			update++
		default:
			add++
		}
	}
	if add > 0 {
		parts = append(parts, fmt.Sprintf("新增 peer %d 个", add))
	}
	if update > 0 {
		parts = append(parts, fmt.Sprintf("修补 peer %d 个", update))
	}
	if remove > 0 {
		parts = append(parts, fmt.Sprintf("删除 peer %d 个", remove))
	}
	return strings.Join(parts, "，")
}

// readDevice 读取内核 WireGuard 设备的真实状态。
func readDevice() (*wgtypes.Device, error) {
	c, err := wgctrl.New()
	if err != nil {
		return nil, fmt.Errorf("%w（连接内核 WireGuard 失败: %v）", errWGClientUnavailable, err)
	}
	defer c.Close()
	return c.Device(*iface)
}

// applyDeviceConfig 把最小修补配置下发到内核设备。
func applyDeviceConfig(cfg wgtypes.Config) error {
	c, err := wgctrl.New()
	if err != nil {
		return fmt.Errorf("连接内核 WireGuard 失败: %w", err)
	}
	defer c.Close()
	return c.ConfigureDevice(*iface, cfg)
}

// configureDeviceFull 全量配置设备（ReplacePeers=true）。
// 只在接口刚被 ensureLink 新建/重建时调用：此时内核里本来就没有会话可保。
func configureDeviceFull(snap coreSnapshot) error {
	priv, err := wgtypes.ParseKey(snap.PrivateKey)
	if err != nil {
		return fmt.Errorf("服务端私钥无效: %w", err)
	}
	port := snap.ListenPort
	cfg := wgtypes.Config{PrivateKey: &priv, ListenPort: &port, ReplacePeers: true}
	for _, c := range snap.Clients {
		if !c.Enabled {
			continue
		}
		pub, err := wgtypes.ParseKey(c.PublicKey)
		if err != nil {
			continue
		}
		pc := wgtypes.PeerConfig{PublicKey: pub, ReplaceAllowedIPs: true}
		if psk, err := wgtypes.ParseKey(c.PresharedKey); c.PresharedKey != "" && err == nil {
			pc.PresharedKey = &psk
		}
		if c.PersistentKeepalive > 0 {
			ka := time.Duration(c.PersistentKeepalive) * time.Second
			pc.PersistentKeepaliveInterval = &ka
		}
		if n, ok := clientAllowedIP(c.IPv4, 32); ok {
			pc.AllowedIPs = append(pc.AllowedIPs, n)
		}
		if n, ok := clientAllowedIP(c.IPv6, 128); ok {
			pc.AllowedIPs = append(pc.AllowedIPs, n)
		}
		cfg.Peers = append(cfg.Peers, pc)
	}
	return applyDeviceConfig(cfg)
}
