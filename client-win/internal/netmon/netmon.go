//go:build windows

// Package netmon 采集 Windows 物理网络状态（换网检测 / 端点旁路路由）：
//
//   - 用 GetAdaptersAddresses 拿全部适配器（友好名、ifIndex、OperStatus、IPv4/IPv6 地址、
//     网关、DNS、metric），不解析 ipconfig/route print 这类本地化文本；
//   - 用 iphlpapi!GetBestInterface / GetBestInterfaceEx 拿「到某个目的地址的最佳接口」；
//   - 物理网络签名 = 非隧道适配器的 {ifIndex, OperStatus, IPv4 地址集, IPv6 地址集,
//     网关集, DNS 集} + 最佳默认接口 ifIndex，用于 2s 轮询判断是否换网；
//   - 采集时排除 Wintun 虚拟网卡（名字 Homing / 描述含 Wintun）与内核 WireGuard 隧道，
//     否则隧道自己建/拆适配器、改路由会被误判成「换网」形成重建死循环。
package netmon

import (
	"encoding/binary"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// 适配器类型 / 状态常量（netioapi.h）。
const (
	IFTypeTunnel         = 131 // IF_TYPE_TUNNEL
	IFTypeSoftwareLoopbk = 24  // IF_TYPE_SOFTWARE_LOOPBACK
	IfOperStatusUp       = 1
)

// HomingIfName 是客户端 Wintun 虚拟网卡名（wireguard-go tun.CreateTUN 的名字）。
const HomingIfName = "Homing"

// Adapter 一个网络适配器的快照。
type Adapter struct {
	IfIndex     uint32   `json:"ifIndex"`
	IPv6IfIndex uint32   `json:"ipv6IfIndex,omitempty"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	IfType      uint32   `json:"ifType"`
	OperStatus  uint32   `json:"operStatus"`
	Mtu         uint32   `json:"mtu"`
	IPv4        []string `json:"ipv4,omitempty"` // CIDR，例如 192.168.1.20/24
	IPv6        []string `json:"ipv6,omitempty"`
	Gateways    []string `json:"gateways,omitempty"`
	DNSServers  []string `json:"dns,omitempty"`
	IPv4Metric  uint32   `json:"ipv4Metric,omitempty"`
	IPv6Metric  uint32   `json:"ipv6Metric,omitempty"`
}

// Up 判断适配器是否处于 Up 状态。
func (a Adapter) Up() bool { return a.OperStatus == IfOperStatusUp }

// Snapshot 一次网络状态采集的结果。
type Snapshot struct {
	Adapters    []Adapter `json:"adapters"`
	BestV4Index uint32    `json:"bestV4Index"`
	BestV6Index uint32    `json:"bestV6Index"`
	HasDefault  bool      `json:"hasDefault"` // 是否存在可用的默认路由（能上网）
	physical    []Adapter // 缓存的物理适配器（Collect 时算好）
}

// Route 到某个目的地址的物理路由信息。
type Route struct {
	IfIndex   uint32 `json:"ifIndex"`
	Interface string `json:"interface"` // 物理网卡友好名（netsh 用）
	NextHop   net.IP `json:"-"`         // 物理网关，nil 表示 on-link
}

// ErrNoRoute 表示找不到可用的物理接口。
var ErrNoRoute = fmt.Errorf("找不到可用的物理网卡（网络未连接？）")

// bestInterfaceFn 可在测试里替换。
var bestInterfaceFn = BestInterface

// Collect 采集当前网络状态。
func Collect() (Snapshot, error) {
	flags := uint32(windows.GAA_FLAG_INCLUDE_GATEWAYS | windows.GAA_FLAG_SKIP_ANYCAST | windows.GAA_FLAG_SKIP_MULTICAST | windows.GAA_FLAG_INCLUDE_PREFIX)
	var buf []byte
	var size uint32 = 16 * 1024
	for attempt := 0; attempt < 4; attempt++ {
		buf = make([]byte, size)
		first := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, flags, 0, first, &size)
		if err == nil {
			s := parseAdapters(first)
			s.BestV4Index = bestOrDefault(net.IPv4(8, 8, 8, 8))
			s.BestV6Index = bestOrDefault(net.ParseIP("2001:4860:4860::8888"))
			s.HasDefault = s.BestV4Index != 0 || s.BestV6Index != 0
			s.physical = s.computePhysical()
			return s, nil
		}
		if err == windows.ERROR_BUFFER_OVERFLOW || err == syscall.ERROR_BUFFER_OVERFLOW {
			if size < 4096 {
				size = 4096
			}
			continue
		}
		return Snapshot{}, fmt.Errorf("GetAdaptersAddresses 失败: %w", err)
	}
	return Snapshot{}, fmt.Errorf("GetAdaptersAddresses 缓冲区不足")
}

func bestOrDefault(ip net.IP) uint32 {
	if idx, err := bestInterfaceFn(ip); err == nil {
		return idx
	}
	return 0
}

func parseAdapters(first *windows.IpAdapterAddresses) Snapshot {
	var s Snapshot
	for aa := first; aa != nil; aa = aa.Next {
		a := Adapter{
			IfIndex:     aa.IfIndex,
			IPv6IfIndex: aa.Ipv6IfIndex,
			IfType:      aa.IfType,
			OperStatus:  aa.OperStatus,
			Mtu:         aa.Mtu,
			IPv4Metric:  aa.Ipv4Metric,
			IPv6Metric:  aa.Ipv6Metric,
			Name:        utf16PtrString(aa.FriendlyName),
			Description: utf16PtrString(aa.Description),
		}
		for ua := aa.FirstUnicastAddress; ua != nil; ua = ua.Next {
			ip := ua.Address.IP()
			if ip == nil {
				continue
			}
			if v4 := ip.To4(); v4 != nil {
				a.IPv4 = append(a.IPv4, fmt.Sprintf("%s/%d", v4.String(), ua.OnLinkPrefixLength))
			} else {
				a.IPv6 = append(a.IPv6, fmt.Sprintf("%s/%d", ip.String(), ua.OnLinkPrefixLength))
			}
		}
		for g := aa.FirstGatewayAddress; g != nil; g = g.Next {
			if ip := g.Address.IP(); ip != nil {
				a.Gateways = append(a.Gateways, ip.String())
			}
		}
		for d := aa.FirstDnsServerAddress; d != nil; d = d.Next {
			if ip := d.Address.IP(); ip != nil {
				a.DNSServers = append(a.DNSServers, ip.String())
			}
		}
		sort.Strings(a.IPv4)
		sort.Strings(a.IPv6)
		sort.Strings(a.Gateways)
		sort.Strings(a.DNSServers)
		s.Adapters = append(s.Adapters, a)
	}
	return s
}

// utf16PtrString 把 Windows 宽字符串转成 Go 字符串（nil 安全）。
func utf16PtrString(p *uint16) string {
	if p == nil {
		return ""
	}
	return windows.UTF16PtrToString(p)
}

// IsExcluded 判断适配器是否应从「物理网络签名 / 路由选择」里排除：
// 回环、隧道类、Wintun 虚拟网卡（含名字 Homing / 描述含 Wintun、WireGuard）。
func IsExcluded(a Adapter) bool {
	name := strings.ToLower(a.Name)
	desc := strings.ToLower(a.Description)
	if a.IfType == IFTypeSoftwareLoopbk || a.IfType == IFTypeTunnel {
		return true
	}
	if name == "" || strings.Contains(name, "loopback") {
		return true
	}
	if strings.EqualFold(a.Name, HomingIfName) {
		return true
	}
	if strings.Contains(desc, "wintun") || strings.Contains(desc, "wireguard") {
		return true
	}
	// 一些 Wintun 安装的中文描述里没有 Wintun 字样，但会带 Homing 名称，上面已覆盖。
	if strings.Contains(name, "homing") {
		return true
	}
	return false
}

// computePhysical 返回所有非隧道适配器（包含 Down 的，用于签名）和 Up 的物理适配器。
func (s Snapshot) computePhysical() []Adapter {
	out := make([]Adapter, 0, len(s.Adapters))
	for _, a := range s.Adapters {
		if IsExcluded(a) {
			continue
		}
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IfIndex < out[j].IfIndex })
	return out
}

// Physical 返回所有非隧道适配器（可能包含未连接的），按 ifIndex 排序。
func (s Snapshot) Physical() []Adapter {
	if s.physical != nil {
		return s.physical
	}
	return s.computePhysical()
}

// UpPhysical 返回处于 Up 状态的物理适配器。
func (s Snapshot) UpPhysical() []Adapter {
	var out []Adapter
	for _, a := range s.Physical() {
		if a.Up() {
			out = append(out, a)
		}
	}
	return out
}

// AdapterByIndex 按 ifIndex（或 IPv6 ifIndex）查找适配器。
func (s Snapshot) AdapterByIndex(index uint32) (Adapter, bool) {
	if index == 0 {
		return Adapter{}, false
	}
	for _, a := range s.Adapters {
		if a.IfIndex == index || (a.IPv6IfIndex != 0 && a.IPv6IfIndex == index) {
			return a, true
		}
	}
	return Adapter{}, false
}

// Fingerprint 返回物理网络签名的稳定字符串：适配器集合 / 状态 / 地址 / 网关 / DNS +
// 最佳默认接口 ifIndex。签名变化 = 换网（切换 Wi-Fi、插拔网线、DHCP 换地址等）。
func (s Snapshot) Fingerprint() string {
	var lines []string
	for _, a := range s.Physical() {
		lines = append(lines, fmt.Sprintf("if=%d|name=%s|type=%d|oper=%d|v4=%s|v6=%s|gw=%s|dns=%s",
			a.IfIndex, a.Name, a.IfType, a.OperStatus,
			strings.Join(a.IPv4, ","), strings.Join(a.IPv6, ","),
			strings.Join(a.Gateways, ","), strings.Join(a.DNSServers, ",")))
	}
	return fmt.Sprintf("best4=%d|best6=%d|default=%t\n%s",
		s.BestV4Index, s.BestV6Index, s.HasDefault, strings.Join(lines, "\n"))
}

// Summary 返回一行可读摘要（日志 / --selftest 用）。
func (s Snapshot) Summary() string {
	ups := s.UpPhysical()
	names := make([]string, 0, len(ups))
	for _, a := range ups {
		name := a.Name
		if len(a.IPv4) > 0 {
			name += "(" + a.IPv4[0] + ")"
		}
		names = append(names, name)
	}
	if len(names) == 0 {
		return "没有已连接的物理网卡"
	}
	return fmt.Sprintf("物理网卡 %d 个：%s；默认接口 v4=%d v6=%d",
		len(ups), strings.Join(names, "、"), s.BestV4Index, s.BestV6Index)
}

// HasGlobalIPv6 判断本机是否有可用的公网 IPv6 地址（排除 ULA / link-local / 回环）。
func (s Snapshot) HasGlobalIPv6() bool {
	for _, a := range s.Physical() {
		if !a.Up() {
			continue
		}
		for _, cidr := range a.IPv6 {
			host := cidr
			if i := strings.IndexByte(cidr, '/'); i > 0 {
				host = cidr[:i]
			}
			ip := net.ParseIP(host)
			if ip == nil || ip.To4() != nil {
				continue
			}
			if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
				continue
			}
			if !ip.IsGlobalUnicast() {
				continue
			}
			// fc00::/7 是 ULA（本客户端的隧道地址就是 fdcc::/…），不算公网 IPv6。
			if len(ip) == net.IPv6len && (ip[0]&0xfe) == 0xfc {
				continue
			}
			return true
		}
	}
	return false
}

// PhysicalDNS 返回非隧道适配器的 DNS 服务器（最佳默认接口的 DNS 排在最前）。
// 用来给「公告板 TXT 查询」选一个物理网络可达的 DNS，避免走隧道 DNS 形成死循环。
func (s Snapshot) PhysicalDNS() []string {
	var ordered []Adapter
	if best, ok := s.AdapterByIndex(s.BestV4Index); ok && !IsExcluded(best) {
		ordered = append(ordered, best)
	}
	for _, a := range s.UpPhysical() {
		if len(ordered) > 0 && a.IfIndex == ordered[0].IfIndex {
			continue
		}
		ordered = append(ordered, a)
	}
	seen := map[string]bool{}
	var out []string
	add := func(ip string) {
		if ip == "" || seen[ip] {
			return
		}
		// 127.x / ::1 这类本机 stub 解析器对 DNS 查询没意义。
		if strings.HasPrefix(ip, "127.") || ip == "::1" {
			return
		}
		seen[ip] = true
		out = append(out, ip)
	}
	// IPv4 优先（v6 DNS 在没有公网 v6 的网络上不可达）。
	for _, a := range ordered {
		for _, ip := range a.DNSServers {
			if net.ParseIP(ip).To4() != nil {
				add(ip)
			}
		}
	}
	for _, a := range ordered {
		for _, ip := range a.DNSServers {
			if net.ParseIP(ip).To4() == nil {
				add(ip)
			}
		}
	}
	return out
}

// DefaultInterface 返回最佳默认接口（没有默认路由时回退到 Up + 有网关的适配器）。
func (s Snapshot) DefaultInterface() (Adapter, bool) {
	if best, ok := s.AdapterByIndex(s.BestV4Index); ok && !IsExcluded(best) && best.Up() {
		return best, true
	}
	for _, a := range s.UpPhysical() {
		if len(a.Gateways) > 0 {
			return a, true
		}
	}
	for _, a := range s.UpPhysical() {
		return a, true
	}
	return Adapter{}, false
}

// RouteFromSnapshot 根据已有快照和最佳接口 ifIndex 计算物理路由。
// bestIf 为 0 或指向被排除的适配器时，自动回退到默认接口。
func RouteFromSnapshot(s Snapshot, ip net.IP, bestIf uint32) (Route, bool) {
	var ad Adapter
	var ok bool
	if bestIf != 0 {
		if a, found := s.AdapterByIndex(bestIf); found && !IsExcluded(a) && a.Up() {
			ad, ok = a, true
		}
	}
	if !ok {
		ad, ok = s.DefaultInterface()
	}
	if !ok {
		return Route{}, false
	}
	r := Route{IfIndex: ad.IfIndex, Interface: ad.Name}
	if ip == nil {
		return r, true
	}
	// 目的地址就在该网卡的直连网段（例如端点在家里的同一个局域网）：
	// 走 on-link，不经过网关（否则网关还要转发一次，甚至被 ICMP 重定向）。
	if adapterOnLink(ad, ip) {
		return r, true
	}
	for _, gw := range ad.Gateways {
		g := net.ParseIP(gw)
		if g == nil {
			continue
		}
		if (g.To4() != nil) == (ip.To4() != nil) {
			r.NextHop = g
			break
		}
	}
	return r, true
}

// adapterOnLink 判断 ip 是否落在适配器的直连网段里。
func adapterOnLink(a Adapter, ip net.IP) bool {
	cidrs := a.IPv4
	if ip.To4() == nil {
		cidrs = a.IPv6
	}
	for _, cidr := range cidrs {
		if _, n, err := net.ParseCIDR(cidr); err == nil && n.Contains(ip) {
			return true
		}
	}
	return false
}

// RouteFor 采集当前网络，并返回「到 ip 应该走哪个物理网卡/网关」。
func RouteFor(ip net.IP) (Route, error) {
	s, err := Collect()
	if err != nil {
		return Route{}, err
	}
	best := uint32(0)
	if ip != nil {
		if idx, err := bestInterfaceFn(ip); err == nil {
			best = idx
		}
	}
	r, ok := RouteFromSnapshot(s, ip, best)
	if !ok {
		return Route{}, ErrNoRoute
	}
	return r, nil
}

// HasDefaultRoute 快速判断当前是否有默认路由（没有就等网络恢复，不重建）。
func HasDefaultRoute() bool {
	s, err := Collect()
	if err != nil {
		return false
	}
	return s.HasDefault || len(s.UpPhysical()) > 0 && s.hasGateway()
}

func (s Snapshot) hasGateway() bool {
	for _, a := range s.UpPhysical() {
		if len(a.Gateways) > 0 {
			return true
		}
	}
	return false
}

// ---- iphlpapi：GetBestInterface / GetBestInterfaceEx ----

var (
	iphlpapiOnce           sync.Once
	iphlpapiDLL            *syscall.LazyDLL
	procGetBestInterface   *syscall.LazyProc
	procGetBestInterfaceEx *syscall.LazyProc
)

func loadIPHLPAPI() {
	iphlpapiDLL = syscall.NewLazyDLL("iphlpapi.dll")
	procGetBestInterface = iphlpapiDLL.NewProc("GetBestInterface")
	procGetBestInterfaceEx = iphlpapiDLL.NewProc("GetBestInterfaceEx")
}

// BestInterface 返回到目的 IP 的最佳接口 ifIndex。
// IPv4 用 GetBestInterface，IPv6 用 GetBestInterfaceEx（iphlpapi.dll）。
func BestInterface(ip net.IP) (uint32, error) {
	if ip == nil {
		return 0, fmt.Errorf("目的地址为空")
	}
	iphlpapiOnce.Do(loadIPHLPAPI)
	var index uint32
	if v4 := ip.To4(); v4 != nil {
		r, _, callErr := procGetBestInterface.Call(uintptr(binary.BigEndian.Uint32(v4)), uintptr(unsafe.Pointer(&index)))
		if r != 0 {
			return 0, fmt.Errorf("GetBestInterface(%s) 失败: %v", ip, callErr)
		}
		return index, nil
	}
	var sa windows.RawSockaddrInet6
	sa.Family = windows.AF_INET6
	copy(sa.Addr[:], ip.To16())
	r, _, callErr := procGetBestInterfaceEx.Call(uintptr(unsafe.Pointer(&sa)), uintptr(unsafe.Pointer(&index)))
	if r != 0 {
		return 0, fmt.Errorf("GetBestInterfaceEx(%s) 失败: %v", ip, callErr)
	}
	return index, nil
}
