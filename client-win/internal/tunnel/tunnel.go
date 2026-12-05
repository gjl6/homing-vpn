//go:build windows

// Package tunnel 负责在 Windows 上建立 / 拆除 WireGuard 用户态隧道：
//
//	wintun.dll + wireguard-go（tun.CreateTUN("Homing", mtu) + device）
//	→ netsh 配地址 / MTU / 接口 metric / 端点旁路路由 / 默认路由 / DNS
//	→ 对外提供状态快照、热换端点、幂等拆除、异常退出残留清理。
//
// Windows 没有内核 WireGuard 实现（也没有 wgctrl 支持），所以恒为 userspace 后端。
package tunnel

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"homing/client-win/internal/netcfg"
	"homing/client-win/internal/netmon"
	"homing/client-win/internal/profile"
)

// Version 客户端版本号。
const Version = "1.0.2"

// IfaceName 是 Wintun 虚拟网卡名（随驱动安装，netsh 用的友好名）。
const IfaceName = "Homing"

// StateFileName 是「异常退出残留清理」状态文件名（放在 %ProgramData%\Homing\）。
const StateFileName = "state.json"

// 建隧道超时参数。
const (
	waitInterfaceTimeout = 6 * time.Second
	waitInterfacePoll    = 100 * time.Millisecond
)

// Options 建隧道可选参数。
type Options struct {
	// StateDir 用于保存「异常退出清理计划」的目录（一般为 %ProgramData%\Homing）。
	StateDir string
	// Runner 外部命令执行器，nil 时用 netcfg.ExecRunner{}。
	Runner netcfg.Runner
	// Logf 日志回调（可为 nil）。
	Logf func(format string, args ...interface{})
	// SkipStaleCleanup 为 true 时不清理上次残留（测试 / dry-run 用）。
	SkipStaleCleanup bool
}

func (o Options) runner() netcfg.Runner {
	if o.Runner != nil {
		return o.Runner
	}
	return netcfg.ExecRunner{}
}

func (o Options) logf(format string, args ...interface{}) {
	if o.Logf != nil {
		o.Logf(format, args...)
	}
}

// PeerStats 是 WireGuard 第一个 peer 的运行时状态。
type PeerStats struct {
	Endpoint  string    `json:"endpoint"`
	Handshake time.Time `json:"handshake"`
	RxBytes   int64     `json:"rxBytes"`
	TxBytes   int64     `json:"txBytes"`
}

// Status 是隧道状态快照（给 UI / daemon 用）。
type Status struct {
	Running             bool     `json:"running"`
	Backend             string   `json:"backend"`
	Iface               string   `json:"iface"`
	Endpoint            string   `json:"endpoint,omitempty"`
	LatestHandshakeUnix int64    `json:"latestHandshakeUnix,omitempty"`
	HandshakeAgeSeconds int      `json:"handshakeAgeSeconds"`
	RxBytes             int64    `json:"rxBytes"`
	TxBytes             int64    `json:"txBytes"`
	Addresses           []string `json:"addresses,omitempty"`
	EndpointCandidates  []string `json:"endpointCandidates,omitempty"`
	SinceUnix           int64    `json:"sinceUnix,omitempty"`
	LastError           string   `json:"lastError,omitempty"`
}

// Tunnel 一个已建立的隧道实例（持有 wintun/wireguard-go 句柄，必须同进程内使用）。
type Tunnel struct {
	profile  *profile.Profile
	tunDev   tun.Device
	dev      *device.Device
	iface    string
	ifIndex  uint32
	since    time.Time
	endpoint string

	plan     netcfg.Plan // 本次连接实际执行的清理计划（Down 时用）
	stateDir string
	runner   netcfg.Runner
	logf     func(format string, args ...interface{})

	mu     sync.Mutex
	closed bool
}

// Up 建立隧道：解析端点 → 创建 Wintun 适配器 → wireguard-go 配置 → netsh 配网络。
// 失败时自动回滚（关闭设备 + 清理已加的路由 / DNS），返回友好错误。
func Up(p *profile.Profile, opts Options) (*Tunnel, error) {
	if p == nil {
		return nil, fmt.Errorf("配置为空")
	}
	if err := p.Normalize(); err != nil {
		return nil, err
	}
	runner := opts.runner()

	// 0) 清理上次异常退出的残留（旁路路由 / DNS）。失败只记日志，不阻塞连接。
	if !opts.SkipStaleCleanup && opts.StateDir != "" {
		for _, line := range CleanupStale(opts.StateDir, runner) {
			opts.logf("%s", line)
		}
	}

	// 1) 解析端点（此时隧道未起，走系统 DNS，避免「隧道没通 → DNS 也进隧道 → 永远查不到」）。
	resolved, warnings, err := ResolveEndpoints(p, netmon.HasDefaultRoute())
	for _, w := range warnings {
		opts.logf("⚠ %s", w)
	}
	if err != nil {
		return nil, err
	}
	opts.logf("端点解析完成: %s", strings.Join(resolved, ", "))

	// 2) 采集端点物理路由（必须在添加隧道默认路由之前，否则 GetBestInterface 会指向自己）。
	endpointRoutes, err := endpointPhysicalRoutes(resolved)
	if err != nil {
		return nil, err
	}
	for _, r := range endpointRoutes {
		opts.logf("端点旁路: %s → 物理网卡 %q 网关 %v", r.IP, r.Interface, r.NextHop)
	}

	// 3) 创建 Wintun 适配器（需要 wintun.dll 与管理权限）。
	tunDev, err := tun.CreateTUN(IfaceName, p.MTU)
	if err != nil {
		return nil, fmt.Errorf("创建 Wintun 适配器 %q 失败（wintun.dll 缺失？请确认以管理员身份运行、wintun.dll 与 exe 同目录）: %w", IfaceName, err)
	}
	t := &Tunnel{
		profile:  p,
		tunDev:   tunDev,
		iface:    IfaceName,
		since:    time.Now(),
		stateDir: opts.StateDir,
		runner:   runner,
		logf:     opts.Logf,
	}
	// 任何后续失败都走回滚。
	success := false
	defer func() {
		if !success {
			_ = t.Down()
		}
	}()

	// 4) 启动用户态 WireGuard 并下发配置（listen_port=0，Windows 不需要也不支持 fwmark）。
	logger := device.NewLogger(device.LogLevelError, "homing: ")
	t.dev = device.NewDevice(tunDev, conn.NewDefaultBind(), logger)
	if err := t.dev.IpcSet(uapiConfig(p, resolved)); err != nil {
		return nil, fmt.Errorf("下发 WireGuard 配置失败: %w", err)
	}
	if err := t.dev.Up(); err != nil {
		return nil, fmt.Errorf("启动用户态 WireGuard 失败: %w", err)
	}
	opts.logf("Wintun 适配器已创建，WireGuard 用户态已启动（MTU=%d）", p.MTU)

	// 5) 等适配器在系统里可见（netsh 需要按名字找接口）。
	iface, err := waitInterface(IfaceName, waitInterfaceTimeout)
	if err != nil {
		return nil, err
	}
	t.iface = iface.Name
	t.ifIndex = uint32(iface.Index)

	// 6) 生成并执行 netsh 计划。
	plan := netcfg.BuildPlan(netcfg.Request{Iface: t.iface, Profile: p, Endpoints: endpointRoutes})
	t.plan = plan
	opts.logf("开始配置 Windows 网络（%d 条 netsh 命令）", len(plan.Setup))
	if criticalErr, softErrs := netcfg.ExecPlan(runner, plan.Setup); criticalErr != nil {
		return nil, fmt.Errorf("配置 Windows 网络失败: %w", criticalErr)
	} else {
		for _, se := range softErrs {
			opts.logf("⚠ %v", se)
		}
	}

	// 7) 记录清理计划，供正常断开与异常退出后清理。
	if opts.StateDir != "" {
		if err := writeState(opts.StateDir, &persistedState{
			Iface:   t.iface,
			Cleanup: plan.Cleanup,
			SavedAt: time.Now().Unix(),
			Version: Version,
		}); err != nil {
			opts.logf("⚠ 写状态文件失败（异常退出后可能残留路由）: %v", err)
		}
	}

	if len(resolved) > 0 {
		t.endpoint = resolved[0]
	}
	success = true
	opts.logf("隧道已建立: 接口=%s ifIndex=%d 端点=%s 地址=%s", t.iface, t.ifIndex, t.endpoint, strings.Join(p.Addresses, ","))
	return t, nil
}

// waitInterface 轮询等待 Wintun 适配器在系统里出现。
func waitInterface(name string, timeout time.Duration) (*net.Interface, error) {
	deadline := time.Now().Add(timeout)
	var lastErr error
	for time.Now().Before(deadline) {
		iface, err := net.InterfaceByName(name)
		if err == nil && iface.Index > 0 {
			return iface, nil
		}
		lastErr = err
		time.Sleep(waitInterfacePoll)
	}
	return nil, fmt.Errorf("等待 Wintun 适配器 %q 出现超时（%s）: %v", name, timeout, lastErr)
}

// endpointPhysicalRoutes 为每个解析后的端点找物理出口。
func endpointPhysicalRoutes(endpoints []string) ([]netcfg.EndpointRoute, error) {
	seen := map[string]bool{}
	var out []netcfg.EndpointRoute
	for _, ep := range endpoints {
		host, _, err := net.SplitHostPort(ep)
		if err != nil {
			return nil, fmt.Errorf("端点 %q 格式不对: %w", ep, err)
		}
		ip := net.ParseIP(strings.Trim(host, "[]"))
		if ip == nil {
			return nil, fmt.Errorf("端点 %q 的 IP 无法识别", ep)
		}
		key := ip.String()
		if seen[key] {
			continue
		}
		seen[key] = true
		route, err := netmon.RouteFor(ip)
		if err != nil {
			return nil, fmt.Errorf("找不到端点 %s 的物理出口（网络未连接？）: %w", ip, err)
		}
		out = append(out, netcfg.EndpointRoute{IP: ip, Interface: route.Interface, NextHop: route.NextHop})
	}
	return out, nil
}

// Endpoint 返回当前生效的端点（host:port）。
func (t *Tunnel) Endpoint() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.endpoint
}

// Iface 返回虚拟网卡名。
func (t *Tunnel) Iface() string { return t.iface }

// IfIndex 返回虚拟网卡 ifIndex。
func (t *Tunnel) IfIndex() uint32 { return t.ifIndex }

// Kind 返回后端类型（Windows 恒为 userspace）。
func (t *Tunnel) Kind() string { return "userspace" }

// Stats 读取当前 peer 状态（端点 / 最近握手 / 收发字节）。
func (t *Tunnel) Stats() (PeerStats, error) {
	var st PeerStats
	t.mu.Lock()
	dev := t.dev
	t.mu.Unlock()
	if dev == nil {
		return st, fmt.Errorf("隧道未运行")
	}
	text, err := dev.IpcGet()
	if err != nil {
		return st, fmt.Errorf("读取隧道状态失败: %w", err)
	}
	st = parsePeerStats(text)
	if st.Endpoint != "" {
		t.mu.Lock()
		t.endpoint = st.Endpoint
		t.mu.Unlock()
	}
	return st, nil
}

// Status 返回状态快照。
func (t *Tunnel) Status() Status {
	st := Status{
		Running:             t != nil,
		Backend:             "userspace",
		Iface:               IfaceName,
		HandshakeAgeSeconds: -1,
		SinceUnix:           0,
		EndpointCandidates:  nil,
	}
	if t == nil {
		st.Running = false
		return st
	}
	st.Iface = t.iface
	if !t.since.IsZero() {
		st.SinceUnix = t.since.Unix()
	}
	st.Addresses = append([]string{}, t.profile.Addresses...)
	st.EndpointCandidates = t.profile.CandidateEndpoints()
	if peer, err := t.Stats(); err == nil {
		st.Endpoint = peer.Endpoint
		st.RxBytes = peer.RxBytes
		st.TxBytes = peer.TxBytes
		if !peer.Handshake.IsZero() {
			st.LatestHandshakeUnix = peer.Handshake.Unix()
			age := int(time.Since(peer.Handshake).Seconds())
			if age < 0 {
				age = 0
			}
			st.HandshakeAgeSeconds = age
		}
	} else {
		st.LastError = err.Error()
	}
	return st
}

// SetEndpoint 热换对端端点（只改 peer.endpoint，不重建接口、不断流）。
func (t *Tunnel) SetEndpoint(hostport string, peerIndex int) (string, error) {
	t.mu.Lock()
	dev := t.dev
	closed := t.closed
	t.mu.Unlock()
	if closed || dev == nil {
		return "", fmt.Errorf("隧道未运行，无法热换端点")
	}
	addr, err := resolveEndpointSmart(hostport, localHasGlobalIPv6())
	if err != nil {
		return "", fmt.Errorf("解析端点 %s 失败: %w", hostport, err)
	}
	if peerIndex < 0 || peerIndex >= len(t.profile.Peers) {
		peerIndex = 0
	}
	pubHex, err := keyHex(t.profile.Peers[peerIndex].PublicKey)
	if err != nil {
		return "", fmt.Errorf("peer publicKey 无效: %w", err)
	}
	conf := "public_key=" + pubHex + "\nendpoint=" + addr + "\n"
	if err := dev.IpcSet(conf); err != nil {
		return "", fmt.Errorf("热换端点失败: %w", err)
	}
	t.mu.Lock()
	t.endpoint = addr
	t.mu.Unlock()
	return addr, nil
}

// Down 拆除隧道（幂等）：先删路由 / 还原 DNS，再关闭设备（适配器消失，地址/DNS 随之清理）。
func (t *Tunnel) Down() error {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil
	}
	t.closed = true
	dev := t.dev
	plan := t.plan
	stateDir := t.stateDir
	runner := t.runner
	t.mu.Unlock()

	var errs []string
	// 1) 删路由 / 还原 DNS（幂等，失败只记日志）。
	if len(plan.Cleanup) > 0 {
		criticalErr, softErrs := netcfg.ExecPlan(runner, plan.Cleanup)
		if criticalErr != nil {
			errs = append(errs, criticalErr.Error())
		}
		for _, se := range softErrs {
			_ = se // 拆除阶段的清理失败不视为错误
		}
	}
	// 2) 关闭 wireguard-go 设备：wintun 适配器随之消失，其上的地址 / 路由 / DNS 自动清理。
	if dev != nil {
		dev.Close()
	}
	t.mu.Lock()
	t.dev = nil
	t.tunDev = nil
	t.mu.Unlock()
	// 3) 删除状态文件（已清理干净）。
	if stateDir != "" {
		_ = os.Remove(filepath.Join(stateDir, StateFileName))
	}
	if len(errs) > 0 {
		return fmt.Errorf("拆除隧道时出现错误: %s", strings.Join(errs, "; "))
	}
	return nil
}

// ResolveEndpoints 解析每个 peer 的端点（纯函数，便于 dry-run / 单元测试）。
//
//   - peer.Endpoint 优先；为空时从 profile.Endpoints 里取第一个能解析的；
//   - 域名用系统 DNS 解析；本机没有公网 IPv6 时跳过 v6 结果；
//   - 返回的每个元素都是 "ip:port"（IPv6 带方括号），长度与 p.Peers 一致。
func ResolveEndpoints(p *profile.Profile, hasDefaultRoute bool) ([]string, []string, error) {
	if p == nil {
		return nil, nil, fmt.Errorf("配置为空")
	}
	hasV6 := localHasGlobalIPv6()
	var warnings []string
	out := make([]string, 0, len(p.Peers))
	for i, peer := range p.Peers {
		candidates := append([]string{peer.Endpoint}, p.Endpoints...)
		var resolved string
		var lastErr error
		for _, cand := range candidates {
			cand = strings.TrimSpace(cand)
			if cand == "" {
				continue
			}
			addr, err := resolveEndpointSmart(cand, hasV6)
			if err != nil {
				lastErr = err
				continue
			}
			resolved = addr
			break
		}
		if resolved == "" {
			if lastErr == nil {
				lastErr = fmt.Errorf("配置里没有 endpoint")
			}
			return nil, warnings, fmt.Errorf("解析 peers[%d] 端点失败: %w", i, lastErr)
		}
		if strings.Contains(resolved, "]:") || isIPv6HostPort(resolved) {
			if !hasV6 {
				warnings = append(warnings, "本机没有可用的公网 IPv6，使用 IPv6 端点可能无法连接")
			}
		}
		out = append(out, resolved)
	}
	if !hasDefaultRoute {
		warnings = append(warnings, "当前网络没有默认路由（未联网？）")
	}
	return out, warnings, nil
}

// resolveEndpointSmart 解析 host:port；域名按本机 IPv6 可用性选协议族。
func resolveEndpointSmart(hostport string, hasV6 bool) (string, error) {
	s := strings.TrimSpace(hostport)
	if s == "" {
		return "", fmt.Errorf("端点为空白")
	}
	// 已经是 IP:port 的形式
	if host, port, err := net.SplitHostPort(s); err == nil {
		if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
			return net.JoinHostPort(ip.String(), port), nil
		}
		// 域名 + 端口：解析后选地址
		ips, err := net.LookupIP(strings.Trim(host, "[]"))
		if err != nil {
			return "", fmt.Errorf("域名 %q 解析失败: %w", host, err)
		}
		if ip := chooseIP(ips, hasV6); ip != nil {
			return net.JoinHostPort(ip.String(), port), nil
		}
		return "", fmt.Errorf("域名 %q 没有可用的 IPv4 地址", host)
	}
	// 没有端口的纯 IP / 域名
	if ip := net.ParseIP(strings.Trim(s, "[]")); ip != nil {
		return "", fmt.Errorf("端点 %q 缺少端口（应为 host:port）", s)
	}
	ips, err := net.LookupIP(strings.Trim(s, "[]"))
	if err != nil {
		return "", fmt.Errorf("域名 %q 解析失败: %w", s, err)
	}
	if ip := chooseIP(ips, hasV6); ip != nil {
		return "", fmt.Errorf("端点 %q 缺少端口（应为 host:port）", s)
	}
	return "", fmt.Errorf("无法解析端点 %q", s)
}

// chooseIP 按本机 IPv6 可用性选择地址。
func chooseIP(ips []net.IP, hasV6 bool) net.IP {
	var v6 net.IP
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			return v4
		}
		if v6 == nil && hasV6 {
			v6 = ip
		}
	}
	return v6
}

func isIPv6HostPort(s string) bool {
	host, _, err := net.SplitHostPort(s)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.To4() == nil
}

// localHasGlobalIPv6 判断本机是否有公网 IPv6（netmon 采集失败时退回 net.InterfaceAddrs）。
func localHasGlobalIPv6() bool {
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

// parsePeerStats 解析 wireguard-go 的 IpcGet 输出。
func parsePeerStats(text string) PeerStats {
	var st PeerStats
	for _, line := range strings.Split(text, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch key {
		case "endpoint":
			st.Endpoint = value
		case "last_handshake_time_sec":
			if sec, err := strconv.ParseInt(value, 10, 64); err == nil && sec > 0 {
				st.Handshake = time.Unix(sec, 0)
			}
		case "rx_bytes":
			st.RxBytes, _ = strconv.ParseInt(value, 10, 64)
		case "tx_bytes":
			st.TxBytes, _ = strconv.ParseInt(value, 10, 64)
		}
	}
	return st
}

// PeerPublicKeyHex 返回第一个 peer public key 的十六进制（诊断用）。
func (t *Tunnel) PeerPublicKeyHex() string {
	if t == nil || len(t.profile.Peers) == 0 {
		return ""
	}
	h, err := keyHex(t.profile.Peers[0].PublicKey)
	if err != nil {
		return ""
	}
	return h
}

// VersionString 返回带后端的版本字符串。
func VersionString() string {
	return Version + "-windows-amd64/userspace"
}
