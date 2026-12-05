package main

// STUN 服务器地址解析加固。
//
// 容器/代理环境下 /etc/resolv.conf 经常指向 mihomo 的 fake-ip DNS，解析公网 STUN
// 域名会拿到 198.18.x.x 这类假地址，导致 STUN 永远收不到响应、端点永远发现不了。
// 这里改为直连公共 DNS（-dns-servers，默认 223.5.5.5 / 119.29.29.29 / 8.8.8.8）
// 绕过系统解析；直连全部失败才回落系统解析；结果做 fake-ip / 回环 / 链路本地 /
// 组播过滤，并缓存 last-known-good。启动解析失败不再 Fatal，每 10s 重试；
// 解析成功后每 10min 刷新一次，连续多轮 STUN 零响应时也会强制重解析。

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultDNSServers       = "223.5.5.5:53,119.29.29.29:53,8.8.8.8:53"
	defaultSTUNPort         = "3478"
	dnsQueryTimeout         = 3 * time.Second
	resolverRetryInterval   = 10 * time.Second
	resolverRefreshInterval = 10 * time.Minute
	maxAddrsPerHost         = 2
)

// dnsServers 是解析 STUN 域名时直连的 DNS 服务器列表（逗号分隔）。
var dnsServers = flag.String("dns-servers", defaultDNSServers, "解析 STUN 域名的 DNS 服务器（直连，绕过 /etc/resolv.conf），逗号分隔")

// fakeIPNet 是 mihomo/Clash 等代理的 fake-ip 网段 198.18.0.0/15，
// 解析结果落在这里说明拿到的是代理伪造地址，连过去不可能通。
var fakeIPNet = &net.IPNet{IP: net.IPv4(198, 18, 0, 0).To4(), Mask: net.CIDRMask(15, 32)}

// validResolvedIP 判断 DNS 解析出的地址能否作为 STUN 服务器使用。
// 拒绝：fake-ip 198.18.0.0/15、回环、链路本地（169.254/16、fe80::/10）、
// 未指定地址（0.0.0.0、::）、组播/广播。
func validResolvedIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		if v4.IsUnspecified() || v4.IsLoopback() || v4.IsLinkLocalUnicast() || v4.IsMulticast() {
			return false
		}
		if v4.Equal(net.IPv4bcast) || fakeIPNet.Contains(v4) {
			return false
		}
		return true
	}
	if ip.IsUnspecified() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
		return false
	}
	return true
}

// pickServerIPs 过滤非法解析结果、去重，同一主机最多保留 maxAddrsPerHost 个地址，
// 优先 IPv4（容器内 IPv6 出网大多不可用，留一个 IPv6 仅作兜底）。
func pickServerIPs(ips []net.IP) []net.IP {
	var v4s, v6s []net.IP
	seen := make(map[string]bool, len(ips))
	for _, ip := range ips {
		if !validResolvedIP(ip) {
			continue
		}
		key := ip.String()
		if seen[key] {
			continue
		}
		seen[key] = true
		if ip.To4() != nil {
			v4s = append(v4s, ip)
		} else {
			v6s = append(v6s, ip)
		}
	}
	out := append(v4s, v6s...)
	if len(out) > maxAddrsPerHost {
		out = out[:maxAddrsPerHost]
	}
	return out
}

// normalizeServerSpec 规范化单个 STUN 服务器配置：没写端口时补默认 3478，
// 裸 IPv6 补方括号；无法识别的返回 false。
func normalizeServerSpec(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", false
	}
	if host, port, err := net.SplitHostPort(s); err == nil {
		if strings.TrimSpace(host) == "" {
			return "", false
		}
		if n, err := strconv.Atoi(port); err != nil || n <= 0 || n > 65535 {
			return "", false
		}
		return s, true
	}
	h := strings.Trim(s, "[]")
	if strings.Count(h, ":") > 1 { // 裸 IPv6 地址
		return net.JoinHostPort(h, defaultSTUNPort), true
	}
	if strings.Contains(h, ":") {
		return "", false
	}
	return net.JoinHostPort(h, defaultSTUNPort), true
}

// normalizeServerSpecs 规范化并去重服务器列表。
func normalizeServerSpecs(list []string) []string {
	seen := make(map[string]bool, len(list))
	out := make([]string, 0, len(list))
	for _, s := range list {
		if spec, ok := normalizeServerSpec(s); ok && !seen[spec] {
			seen[spec] = true
			out = append(out, spec)
		}
	}
	return out
}

// defaultServerSpecs 返回 -stun 参数里的默认服务器列表（规范化并去重后）。
func defaultServerSpecs() []string {
	var raw []string
	for _, s := range strings.Split(*stunServers, ",") {
		if s = strings.TrimSpace(s); s != "" {
			raw = append(raw, s)
		}
	}
	return normalizeServerSpecs(raw)
}

// parseDNSServers 解析 -dns-servers，没写端口时补 53。
func parseDNSServers(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(part); err != nil {
			part = net.JoinHostPort(strings.Trim(part, "[]"), "53")
		}
		out = append(out, part)
	}
	if len(out) == 0 {
		out = []string{"223.5.5.5:53"}
	}
	return out
}

// resolverStatus 是 /status 暴露的解析状态快照。
type resolverStatus struct {
	Addrs      []string  `json:"addrs"`
	ResolvedAt time.Time `json:"resolvedAt"`
	LastErr    string    `json:"lastErr"`
	DNSServers []string  `json:"dnsServers"`
	EverOK     bool      `json:"everOk"`
}

// serverResolver 管理 STUN 服务器列表的解析、缓存与刷新。
type serverResolver struct {
	mu         sync.Mutex
	specs      []string
	addrs      []*net.UDPAddr
	cache      map[string][]net.IP // host -> last-known-good
	dns        []string
	resolvedAt time.Time
	everOK     bool
	lastErr    string
	forceCh    chan struct{}
}

var serverRes = newServerResolver(parseDNSServers(defaultDNSServers))

func newServerResolver(dnsList []string) *serverResolver {
	if len(dnsList) == 0 {
		dnsList = []string{"223.5.5.5:53"}
	}
	return &serverResolver{
		cache:   make(map[string][]net.IP),
		dns:     append([]string(nil), dnsList...),
		forceCh: make(chan struct{}, 1),
	}
}

// setDNSServers 更新直连 DNS 列表（启动时从 -dns-servers 读取）。
func (r *serverResolver) setDNSServers(list []string) {
	if len(list) == 0 {
		return
	}
	r.mu.Lock()
	r.dns = append([]string(nil), list...)
	r.mu.Unlock()
}

// setSpecs 更新 STUN 服务器配置；配置变化时触发立即重解析。
func (r *serverResolver) setSpecs(specs []string) {
	specs = normalizeServerSpecs(specs)
	r.mu.Lock()
	same := len(r.specs) == len(specs)
	if same {
		for i := range specs {
			if r.specs[i] != specs[i] {
				same = false
				break
			}
		}
	}
	if !same {
		r.specs = specs
	}
	r.mu.Unlock()
	if !same {
		r.forceResolve()
	}
}

// forceResolve 请求立即重解析（通道容量 1，重复请求自动合并）。
func (r *serverResolver) forceResolve() {
	select {
	case r.forceCh <- struct{}{}:
	default:
	}
}

// run 持续维护解析结果：启动失败每 10s 重试，成功后每 10min 刷新，
// forceResolve 可随时打断等待。
func (r *serverResolver) run() {
	_ = r.resolve()
	for {
		r.mu.Lock()
		everOK := r.everOK
		r.mu.Unlock()
		wait := resolverRefreshInterval
		if !everOK {
			wait = resolverRetryInterval
		}
		timer := time.NewTimer(wait)
		select {
		case <-timer.C:
		case <-r.forceCh:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
		}
		_ = r.resolve()
	}
}

// resolve 解析全部服务器并替换 active 地址；全部失败时保留上次成功结果。
func (r *serverResolver) resolve() error {
	r.mu.Lock()
	specs := append([]string(nil), r.specs...)
	cache := make(map[string][]net.IP, len(r.cache))
	for host, ips := range r.cache {
		cache[host] = append([]net.IP(nil), ips...)
	}
	prevErr := r.lastErr
	r.mu.Unlock()

	var addrs []*net.UDPAddr
	var firstErr error
	usedCache := false
	for _, spec := range specs {
		host, portStr, err := net.SplitHostPort(spec)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("服务器配置 %q 非法: %w", spec, err)
			}
			continue
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port <= 0 || port > 65535 {
			if firstErr == nil {
				firstErr = fmt.Errorf("服务器配置 %q 端口非法", spec)
			}
			continue
		}
		var ips []net.IP
		if lit := net.ParseIP(strings.Trim(host, "[]")); lit != nil {
			// 配置里直接写死 IP：原样使用（允许 127.0.0.1 等调试场景，不做过滤）
			ips = []net.IP{lit}
		} else {
			ips, err = r.resolveHost(host)
			if err != nil {
				if cached := cache[host]; len(cached) > 0 {
					ips = cached
					usedCache = true
					if firstErr == nil {
						firstErr = err
					}
				} else {
					if firstErr == nil {
						firstErr = err
					}
					continue
				}
			}
		}
		for _, ip := range ips {
			addrs = append(addrs, &net.UDPAddr{IP: ip, Port: port})
		}
	}

	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(addrs) > 0 {
		changed := !sameUDPAddrs(r.addrs, addrs)
		r.addrs = addrs
		r.resolvedAt = now
		r.everOK = true
		r.lastErr = ""
		if changed {
			note := ""
			if usedCache {
				note = "（部分主机沿用上次成功解析结果）"
			}
			log.Printf("STUN 服务器地址解析完成：%s%s", joinAddrs(addrs), note)
		}
		return nil
	}
	err := fmt.Errorf("没有可用的 STUN 服务器地址")
	if firstErr != nil {
		err = fmt.Errorf("解析 STUN 服务器失败: %w", firstErr)
	}
	r.lastErr = err.Error()
	if err.Error() != prevErr { // 同一个错误不重复刷日志
		log.Printf("%v（%s 后重试）", err, resolverRetryInterval)
	}
	return err
}

// resolveHost 解析单个域名：先直连 -dns-servers，全部失败才回落系统解析；
// 成功后刷新 last-known-good 缓存。
func (r *serverResolver) resolveHost(host string) ([]net.IP, error) {
	r.mu.Lock()
	dnsList := append([]string(nil), r.dns...)
	r.mu.Unlock()

	var lastErr error
	for _, srv := range dnsList {
		ips, err := lookupWithDNS(srv, host)
		if err != nil {
			lastErr = fmt.Errorf("直连 DNS %s 解析 %s 失败: %w", srv, host, err)
			continue
		}
		picked := pickServerIPs(ips)
		if len(picked) == 0 {
			lastErr = fmt.Errorf("直连 DNS %s 解析 %s 的结果全部非法（fake-ip/回环/链路本地/组播等）", srv, host)
			continue
		}
		r.storeCache(host, picked)
		return picked, nil
	}

	// 直连全部失败才回落系统解析（兼容容器里 DNS 服务器不可直连的环境）
	ctx, cancel := context.WithTimeout(context.Background(), dnsQueryTimeout)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		if lastErr != nil {
			return nil, fmt.Errorf("%v；系统解析也失败: %w", lastErr, err)
		}
		return nil, fmt.Errorf("系统解析 %s 失败: %w", host, err)
	}
	ips := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		ips = append(ips, a.IP)
	}
	picked := pickServerIPs(ips)
	if len(picked) == 0 {
		return nil, fmt.Errorf("系统解析 %s 的结果全部非法（fake-ip/回环/链路本地/组播等）", host)
	}
	r.storeCache(host, picked)
	return picked, nil
}

// lookupWithDNS 用指定 DNS 服务器做一次带 3s 超时的解析（绕过 /etc/resolv.conf）。
func lookupWithDNS(dnsServer, host string) ([]net.IP, error) {
	ctx, cancel := context.WithTimeout(context.Background(), dnsQueryTimeout)
	defer cancel()
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{Timeout: dnsQueryTimeout}
			return d.DialContext(ctx, "udp", dnsServer)
		},
	}
	addrs, err := resolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	ips := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		ips = append(ips, a.IP)
	}
	return ips, nil
}

func (r *serverResolver) storeCache(host string, ips []net.IP) {
	r.mu.Lock()
	r.cache[host] = append([]net.IP(nil), ips...)
	r.mu.Unlock()
}

// currentAddrs 返回当前生效的服务器地址快照。
func (r *serverResolver) currentAddrs() []*net.UDPAddr {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]*net.UDPAddr, len(r.addrs))
	copy(out, r.addrs)
	return out
}

// status 返回解析状态快照（供 /status 展示）。
func (r *serverResolver) status() resolverStatus {
	r.mu.Lock()
	defer r.mu.Unlock()
	st := resolverStatus{
		Addrs:      make([]string, 0, len(r.addrs)),
		ResolvedAt: r.resolvedAt,
		LastErr:    r.lastErr,
		DNSServers: append([]string(nil), r.dns...),
		EverOK:     r.everOK,
	}
	for _, a := range r.addrs {
		st.Addrs = append(st.Addrs, a.String())
	}
	return st
}

func sameUDPAddrs(a, b []*net.UDPAddr) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] == nil || b[i] == nil {
			if a[i] != b[i] {
				return false
			}
			continue
		}
		if a[i].String() != b[i].String() {
			return false
		}
	}
	return true
}

func joinAddrs(addrs []*net.UDPAddr) string {
	parts := make([]string, 0, len(addrs))
	for _, a := range addrs {
		if a != nil {
			parts = append(parts, a.String())
		}
	}
	return strings.Join(parts, ", ")
}
