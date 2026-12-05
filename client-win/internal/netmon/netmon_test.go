//go:build windows

package netmon

import (
	"net"
	"strings"
	"testing"
)

func adapter(ifIndex uint32, name, desc string, oper uint32, v4, v6, gw, dns []string) Adapter {
	return Adapter{
		IfIndex:     ifIndex,
		IPv6IfIndex: ifIndex,
		Name:        name,
		Description: desc,
		IfType:      6, // IF_TYPE_ETHERNET_CSMACD
		OperStatus:  oper,
		IPv4:        v4,
		IPv6:        v6,
		Gateways:    gw,
		DNSServers:  dns,
	}
}

func baseSnapshot() Snapshot {
	return Snapshot{
		Adapters: []Adapter{
			adapter(5, "以太网", "Realtek PCIe GbE Family Controller", IfOperStatusUp,
				[]string{"192.168.1.20/24"}, []string{"fe80::1/64"}, []string{"192.168.1.1"}, []string{"192.168.1.1"}),
			adapter(9, "Homing", "Wintun Userspace Tunnel", IfOperStatusUp,
				[]string{"10.8.0.5/32"}, []string{"fdcc:ad94:bacf:61a4::cafe:5/128"}, nil, []string{"192.168.1.1"}),
			adapter(1, "Loopback Pseudo-Interface 1", "Software Loopback", IfOperStatusUp,
				[]string{"127.0.0.1/8"}, []string{"::1/128"}, nil, nil),
		},
		BestV4Index: 5,
		BestV6Index: 5,
		HasDefault:  true,
	}
}

func TestIsExcluded(t *testing.T) {
	for _, tc := range []struct {
		a    Adapter
		want bool
	}{
		{adapter(9, "Homing", "Wintun Userspace Tunnel", IfOperStatusUp, nil, nil, nil, nil), true},
		{adapter(9, "homing", "", IfOperStatusUp, nil, nil, nil, nil), true},
		{adapter(9, "MyAdapter", "Some Wintun Tunnel", IfOperStatusUp, nil, nil, nil, nil), true},
		{adapter(9, "wg0", "WireGuard Tunnel", IfOperStatusUp, nil, nil, nil, nil), true},
		{adapter(1, "Loopback Pseudo-Interface 1", "Software Loopback", IfOperStatusUp, nil, nil, nil, nil), true},
		{adapter(5, "以太网", "Realtek", IfOperStatusUp, nil, nil, nil, nil), false},
		{adapter(5, "", "Realtek", IfOperStatusUp, nil, nil, nil, nil), true},
		{adapter(5, "vEthernet (WSL)", "Hyper-V Virtual Ethernet Adapter", IfOperStatusUp, nil, nil, nil, nil), false},
	} {
		if got := IsExcluded(tc.a); got != tc.want {
			t.Errorf("IsExcluded(%q/%q)=%v want %v", tc.a.Name, tc.a.Description, got, tc.want)
		}
	}
}

func TestFingerprintStableAndTunnelExcluded(t *testing.T) {
	s1 := baseSnapshot()
	s2 := baseSnapshot()
	if s1.Fingerprint() != s2.Fingerprint() {
		t.Fatal("fingerprint should be deterministic")
	}
	fp := s1.Fingerprint()
	if strings.Contains(fp, "Homing") || strings.Contains(fp, "Loopback") {
		t.Errorf("tunnel/loopback adapter should be excluded from signature: %s", fp)
	}
	if !strings.Contains(fp, "以太网") || !strings.Contains(fp, "best4=5") {
		t.Errorf("fingerprint missing physical adapter: %s", fp)
	}
}

func TestFingerprintDetectsChanges(t *testing.T) {
	base := baseSnapshot()
	baseFP := base.Fingerprint()

	// 1) 换网：IP 变化
	s := baseSnapshot()
	s.Adapters[0].IPv4 = []string{"10.0.0.8/24"}
	if s.Fingerprint() == baseFP {
		t.Error("IPv4 change not detected")
	}
	// 2) 网线拔掉：OperStatus 变化
	s = baseSnapshot()
	s.Adapters[0].OperStatus = 2
	if s.Fingerprint() == baseFP {
		t.Error("oper status change not detected")
	}
	// 3) 换 Wi-Fi：最佳默认接口变化
	s = baseSnapshot()
	s.BestV4Index = 7
	if s.Fingerprint() == baseFP {
		t.Error("best interface change not detected")
	}
	// 4) DNS 变化
	s = baseSnapshot()
	s.Adapters[0].DNSServers = []string{"192.168.1.53"}
	if s.Fingerprint() == baseFP {
		t.Error("DNS change not detected")
	}
	// 5) 隧道适配器变化不应该改变签名
	s = baseSnapshot()
	s.Adapters[1].IPv4 = []string{"10.8.0.6/32"}
	s.Adapters[1].DNSServers = []string{"10.8.0.1"}
	if s.Fingerprint() != baseFP {
		t.Error("tunnel adapter change should not affect physical signature")
	}
}

func TestHasGlobalIPv6(t *testing.T) {
	s := baseSnapshot()
	if s.HasGlobalIPv6() {
		t.Error("only link-local v6 should not count as global")
	}
	s.Adapters[0].IPv6 = []string{"2408:8207::1/64"}
	if !s.HasGlobalIPv6() {
		t.Error("global v6 not detected")
	}
	// ULA 不算公网 IPv6
	s.Adapters[0].IPv6 = []string{"fd00::1/64"}
	if s.HasGlobalIPv6() {
		t.Error("ULA should not count as public IPv6")
	}
	// 隧道地址（Wintun fdcc::）也不应算
	s2 := baseSnapshot()
	if s2.HasGlobalIPv6() {
		t.Error("tunnel ULA should be excluded")
	}
}

func TestPhysicalDNSOrder(t *testing.T) {
	s := baseSnapshot()
	s.Adapters[0].DNSServers = []string{"192.168.1.1", "223.5.5.5"}
	// 加一个次优物理网卡（ifIndex 7, 无默认路由）
	s.Adapters = append(s.Adapters, adapter(7, "WLAN", "Intel Wi-Fi", IfOperStatusUp,
		[]string{"192.168.50.2/24"}, nil, []string{"192.168.50.1"}, []string{"192.168.50.1"}))
	got := s.PhysicalDNS()
	if len(got) < 3 || got[0] != "192.168.1.1" {
		t.Errorf("PhysicalDNS = %v", got)
	}
	// 去重
	seen := map[string]bool{}
	for _, d := range got {
		if seen[d] {
			t.Errorf("duplicate DNS %s in %v", d, got)
		}
		seen[d] = true
	}
}

func TestRouteFromSnapshot(t *testing.T) {
	s := baseSnapshot()
	r, ok := RouteFromSnapshot(s, net.ParseIP("203.0.113.10"), 5)
	if !ok || r.Interface != "以太网" || r.NextHop.String() != "192.168.1.1" {
		t.Fatalf("route = %+v ok=%v", r, ok)
	}
	// 最佳接口指向隧道：必须回退到物理网卡，否则 WireGuard 加密包会绕回隧道
	r, ok = RouteFromSnapshot(s, net.ParseIP("203.0.113.10"), 9)
	if !ok || r.Interface != "以太网" {
		t.Fatalf("should fall back to physical adapter, got %+v", r)
	}
	// 没有网关时 NextHop 为 nil（on-link）
	s.Adapters[0].Gateways = nil
	r, ok = RouteFromSnapshot(s, net.ParseIP("203.0.113.10"), 5)
	if !ok || r.NextHop != nil {
		t.Fatalf("on-link route = %+v", r)
	}
	// IPv6 目的地址匹配 IPv6 网关
	s = baseSnapshot()
	s.Adapters[0].Gateways = []string{"192.168.1.1", "fe80::1"}
	r, ok = RouteFromSnapshot(s, net.ParseIP("2001:db8::10"), 5)
	if !ok || r.NextHop.String() != "fe80::1" {
		t.Fatalf("v6 route = %+v", r)
	}
	// 目的地址在同一局域网（on-link）：不应经过网关
	r, ok = RouteFromSnapshot(s, net.ParseIP("192.168.1.50"), 5)
	if !ok || r.NextHop != nil {
		t.Fatalf("on-link route should not have next hop: %+v", r)
	}
	// 目的地址是局域网内的 IPv6（ULA/link-local 所在网段）
	s.Adapters[0].IPv6 = []string{"fdcc:ad94:bacf:61a4::/64"}
	r, ok = RouteFromSnapshot(s, net.ParseIP("fdcc:ad94:bacf:61a4::cafe:2"), 5)
	if !ok || r.NextHop != nil {
		t.Fatalf("on-link v6 route should not have next hop: %+v", r)
	}
}

func TestDefaultInterfaceFallback(t *testing.T) {
	s := baseSnapshot()
	if a, ok := s.DefaultInterface(); !ok || a.Name != "以太网" {
		t.Fatalf("default interface = %+v", a)
	}
	// 只有被排除的接口时，找不到默认接口
	s = Snapshot{Adapters: []Adapter{
		adapter(9, "Homing", "Wintun", IfOperStatusUp, nil, nil, nil, nil),
	}}
	if _, ok := s.DefaultInterface(); ok {
		t.Error("expected no default interface")
	}
}

func TestCollectReal(t *testing.T) {
	s, err := Collect()
	if err != nil {
		t.Fatalf("Collect on real machine: %v", err)
	}
	if len(s.Adapters) == 0 {
		t.Fatal("no adapters collected")
	}
	t.Logf("real network: %s", s.Summary())
	t.Logf("fingerprint:\n%s", s.Fingerprint())
	// 返回的物理网卡里不应有 Wintun 隧道
	for _, a := range s.Physical() {
		if strings.EqualFold(a.Name, "Homing") {
			t.Fatalf("Homing adapter should be excluded from physical list")
		}
	}
	if s.PhysicalDNS() != nil {
		t.Logf("physical DNS: %v", s.PhysicalDNS())
	}
	if len(s.UpPhysical()) > 0 {
		if _, err := RouteFor(net.ParseIP("223.5.5.5")); err != nil {
			t.Logf("RouteFor(223.5.5.5) failed (may have no network): %v", err)
		}
	}
}
