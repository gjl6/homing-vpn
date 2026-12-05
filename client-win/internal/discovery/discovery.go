//go:build windows

// Package discovery 负责从 DNS TXT 公告板里发现网关的最新端点。
//
// 网关（gateway-stun）发布的 TXT 记录格式：
//
//	v1;v4=203.0.113.10:9612;v6=[2001:db8::10]:51820;ts=2026-11-20T05:09:32Z
//
// Windows 上最大的坑：隧道起来后系统默认路由指向 Wintun，若直接查 TXT，
// DNS 查询会进入隧道 → 隧道还没通就永远查不到（死循环）。这里用三重保险让
// 查询走物理网络：
//  1. 优先用「物理网卡自己的 DNS」，LAN DNS 有更具体的直连网段路由，本来就走物理网卡；
//  2. 给 UDP socket 设 IP_UNICAST_IF / IPV6_UNICAST_IF 指定物理接口 ifIndex，
//     并把源地址绑定到物理网卡 IP；
//  3. 由调用方传入 Bypass 钩子：给公共 DNS 服务器临时加一条 /32 物理旁路路由，
//     查完立即删除 —— 完全不依赖系统的接口选择策略。
package discovery

import (
	"context"
	"fmt"
	"net"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"

	"homing/client-win/internal/netmon"
	"homing/client-win/internal/profile"
)

// Result 一次发现的结果。
type Result struct {
	Record string `json:"record"`
	V4     string `json:"v4"`
	V6     string `json:"v6"`
	TS     string `json:"ts"`
	Raw    string `json:"raw,omitempty"`
	Source string `json:"source,omitempty"` // 实际使用的 DNS 服务器
	Error  string `json:"error"`
}

// OK 判断结果是否可用。
func (r Result) OK() bool { return r.Error == "" && (r.V4 != "" || r.V6 != "") }

// Options 查询参数。
type Options struct {
	// IfIndex 物理接口 ifIndex（IP_UNICAST_IF，可为 0）。
	IfIndex uint32
	// LocalAddr 物理接口 IPv4 地址（绑定 UDP 源地址，可为 nil）。
	LocalAddr net.IP
	// DNSServers 候选 DNS 服务器（host 或 host:port）；为空时用默认值。
	DNSServers []string
	// Bypass 可选：为某个 DNS 服务器 IP 临时添加物理旁路路由，返回清理函数。
	Bypass func(ip net.IP) (cleanup func(), err error)
	// Timeout 单次查询总超时，默认 6s。
	Timeout time.Duration
	// Resolve 可注入的解析函数（单元测试用），nil 时用系统解析器。
	Resolve func(ctx context.Context, record, server string, opts Options) ([]string, error)
}

const (
	dnsQueryTimeout = 6 * time.Second
	// IP_UNICAST_IF / IPV6_UNICAST_IF 的选项号（ws2ipdef.h）：31。
	optIPUnicastIf   = 31
	optIPV6UnicastIf = 31
)

// publicFallbackDNS 是最终兜底 DNS（物理旁路后使用）。
var publicFallbackDNS = []string{"223.5.5.5:53", "119.29.29.29:53"}

// Fetch 查询 TXT 记录。无管理员权限时只会「尽力」绕隧道（LAN DNS + 绑定源地址）。
func Fetch(p *profile.Profile, opts Options) Result {
	if p == nil {
		return Result{Error: "配置为空"}
	}
	record := strings.TrimSpace(p.Discovery.Record)
	res := Result{Record: record}
	if record == "" {
		res.Error = "没有配置端点公告的 TXT 记录名（discovery.record）"
		return res
	}
	servers := opts.DNSServers
	if len(servers) == 0 {
		servers = DNSServers(p, nil)
	}
	resolve := opts.Resolve
	if resolve == nil {
		resolve = ResolveTXT
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = dnsQueryTimeout
	}
	var errs []string
	for _, server := range servers {
		host, _, err := net.SplitHostPort(server)
		if err != nil {
			continue
		}
		ip := net.ParseIP(strings.Trim(host, "[]"))
		var cleanup func()
		if opts.Bypass != nil && ip != nil {
			if fn, err := opts.Bypass(ip); err == nil && fn != nil {
				cleanup = fn
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		txts, err := resolve(ctx, record, server, opts)
		cancel()
		if cleanup != nil {
			cleanup()
		}
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", server, err))
			continue
		}
		for _, txt := range txts {
			v4, v6, ts, ok := ParseTXT(txt)
			if !ok {
				continue
			}
			res.V4, res.V6, res.TS, res.Raw, res.Source = v4, v6, ts, txt, server
			return res
		}
		errs = append(errs, server+": TXT 里没有可识别的 v1 记录")
	}
	res.Error = fmt.Sprintf("查询 TXT %s 失败（%s）", record, strings.Join(errs, "; "))
	return res
}

// DNSServers 决定用哪些 DNS 服务器查 TXT：
//  1. profile.discovery.dns 指定的；
//  2. 物理网卡自己的 DNS（推荐：LAN DNS 直连可达，不走隧道）；
//  3. 公共 DNS 兜底（配合 Bypass 临时路由）。
func DNSServers(p *profile.Profile, physical []string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		if host, port, err := net.SplitHostPort(s); err == nil {
			s = net.JoinHostPort(strings.Trim(host, "[]"), port)
		} else if ip := net.ParseIP(strings.Trim(s, "[]")); ip != nil {
			s = net.JoinHostPort(ip.String(), "53")
		} else {
			s = net.JoinHostPort(s, "53")
		}
		if seen[s] {
			return
		}
		host, _, _ := net.SplitHostPort(s)
		ip := net.ParseIP(strings.Trim(host, "[]"))
		if ip != nil && (ip.IsLoopback() || strings.HasPrefix(host, "127.")) {
			return // 127.x stub 解析器查公网 TXT 没意义
		}
		seen[s] = true
		out = append(out, s)
	}
	if p != nil {
		add(strings.TrimSpace(p.Discovery.DNS))
	}
	for _, s := range physical {
		add(s)
	}
	for _, s := range publicFallbackDNS {
		add(s)
	}
	return out
}

// ResolveTXT 用指定 DNS 服务器查询 TXT（走物理网络的三重保险都在这）。
func ResolveTXT(ctx context.Context, record, server string, opts Options) ([]string, error) {
	dialer := net.Dialer{Timeout: 4 * time.Second}
	if opts.LocalAddr != nil {
		if v4 := opts.LocalAddr.To4(); v4 != nil {
			dialer.LocalAddr = &net.UDPAddr{IP: v4}
		}
	}
	if opts.IfIndex != 0 {
		ifIndex := opts.IfIndex
		dialer.Control = func(network, address string, c syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return nil
			}
			ip := net.ParseIP(strings.Trim(host, "[]"))
			return withRawConn(c, func(fd syscall.Handle) {
				setUnicastInterface(fd, ip, ifIndex)
			})
		}
	}
	resolver := &net.Resolver{
		PreferGo:     true,
		StrictErrors: false,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, server)
		},
	}
	return resolver.LookupTXT(ctx, record)
}

// withRawConn 在 RawConn 上执行一个设置回调（回调自身忽略错误）。
func withRawConn(c syscall.RawConn, fn func(fd syscall.Handle)) error {
	return c.Control(func(fd uintptr) { fn(syscall.Handle(fd)) })
}

// setUnicastInterface 尽力把 UDP socket 的出口绑定到物理接口 ifIndex。
// 失败时静默忽略：LAN DNS 本来走直连网段，公共 DNS 还有 Bypass 临时路由兜底。
func setUnicastInterface(fd syscall.Handle, dest net.IP, ifIndex uint32) {
	h := windows.Handle(fd)
	if dest != nil && dest.To4() == nil {
		// IPv6：文档对字节序描述不一致，两种都试一次（失败无副作用）。
		if err := windows.SetsockoptInt(h, windows.IPPROTO_IPV6, optIPV6UnicastIf, int(ifIndex)); err == nil {
			return
		}
		_ = windows.SetsockoptInt(h, windows.IPPROTO_IPV6, optIPV6UnicastIf, int(htonl(ifIndex)))
		return
	}
	// IPv4：IP_UNICAST_IF 要求接口索引为「网络字节序」。
	if err := windows.SetsockoptInt(h, windows.IPPROTO_IP, optIPUnicastIf, int(htonl(ifIndex))); err == nil {
		return
	}
	_ = windows.SetsockoptInt(h, windows.IPPROTO_IP, optIPUnicastIf, int(ifIndex))
}

// htonl 把主机字节序的 32 位整数转成网络字节序。
func htonl(v uint32) uint32 {
	return v<<24 | (v&0xff00)<<8 | (v>>8)&0xff00 | v>>24
}

// ParseTXT 解析一条 TXT 内容（v1;v4=...;v6=...;ts=...）。
func ParseTXT(txt string) (v4, v6, ts string, ok bool) {
	txt = strings.TrimSpace(txt)
	if txt == "" {
		return "", "", "", false
	}
	for _, part := range strings.Split(txt, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k, v, found := strings.Cut(part, "=")
		if !found {
			if strings.EqualFold(part, "v1") {
				ok = true
			}
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "v4":
			v4 = strings.TrimSpace(v)
			ok = true
		case "v6":
			v6 = strings.TrimSpace(v)
			ok = true
		case "ts":
			ts = strings.TrimSpace(v)
		}
	}
	return v4, v6, ts, ok
}

// Choose 按用户偏好挑一个可用端点：
// auto | v4 | v6 | v4,v6 | v6,v4 | v4-only | v6-only。
// 本机没有公网 IPv6 时，即使偏好写了 v6 / v6,v4，也会跳过 v6 退回 v4。
func Choose(p *profile.Profile, r Result, hasV6 bool) string {
	pref := "auto"
	if p != nil {
		pref = strings.ToLower(strings.TrimSpace(p.Discovery.Preferred))
	}
	switch pref {
	case "v4-only":
		return r.V4
	case "v6-only":
		if !hasV6 {
			return ""
		}
		return r.V6
	}
	var order []string
	switch pref {
	case "v4", "v4,v6":
		order = []string{"v4", "v6"}
	case "v6", "v6,v4":
		order = []string{"v6", "v4"}
	default: // auto
		if hasV6 {
			order = []string{"v6", "v4"}
		} else {
			order = []string{"v4", "v6"}
		}
	}
	for _, fam := range order {
		if fam == "v6" && !hasV6 {
			continue
		}
		if fam == "v4" && r.V4 != "" {
			return r.V4
		}
		if fam == "v6" && r.V6 != "" {
			return r.V6
		}
	}
	return ""
}

// Alternate 给出「除了当前端点以外的另一个候选」，用于握手长期失败时轮换。
func Alternate(p *profile.Profile, r Result, current string, hasV6 bool) string {
	var candidates []string
	candidates = append(candidates, Choose(p, r, hasV6))
	if p == nil || strings.ToLower(strings.TrimSpace(p.Discovery.Preferred)) != "v6-only" {
		candidates = append(candidates, r.V4)
	}
	if hasV6 && (p == nil || strings.ToLower(strings.TrimSpace(p.Discovery.Preferred)) != "v4-only") {
		candidates = append(candidates, r.V6)
	}
	for _, c := range candidates {
		if c != "" && c != current {
			return c
		}
	}
	return ""
}

// EndpointIsIPv6 判断端点是否是 IPv6 字面量（域名 / 主机名返回 false）。
func EndpointIsIPv6(endpoint string) bool {
	host := strings.TrimSpace(endpoint)
	if host == "" {
		return false
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	} else {
		host = strings.Trim(host, "[]")
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.To4() == nil
}

// HasGlobalIPv6 判断本机是否有可用的公网 IPv6 地址（排除 ULA/link-local/回环）。
func HasGlobalIPv6() bool {
	if s, err := netmon.Collect(); err == nil {
		return s.HasGlobalIPv6()
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		ipnet, ok := a.(*net.IPNet)
		if !ok || ipnet.IP.To4() != nil {
			continue
		}
		ip := ipnet.IP
		if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || !ip.IsGlobalUnicast() {
			continue
		}
		if len(ip) == net.IPv6len && (ip[0]&0xfe) == 0xfc {
			continue
		}
		return true
	}
	return false
}

// PhysicalConfig 返回「查公告板用的物理网络参数」：默认物理接口 ifIndex、
// 该接口的 IPv4 地址、物理 DNS 服务器列表。
func PhysicalConfig() (ifIndex uint32, localIP net.IP, dns []string) {
	s, err := netmon.Collect()
	if err != nil {
		return 0, nil, nil
	}
	ad, ok := s.DefaultInterface()
	if !ok {
		return 0, nil, s.PhysicalDNS()
	}
	for _, cidr := range ad.IPv4 {
		host := cidr
		if i := strings.IndexByte(cidr, '/'); i > 0 {
			host = cidr[:i]
		}
		if ip := net.ParseIP(host); ip != nil {
			localIP = ip
			break
		}
	}
	return ad.IfIndex, localIP, s.PhysicalDNS()
}
