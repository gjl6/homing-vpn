package main

// STUN 服务器 DNS 解析结果过滤单测：fake-ip / 回环 / 链路本地 / 组播等。

import (
	"net"
	"testing"
)

func TestValidResolvedIP(t *testing.T) {
	cases := []struct {
		ip   string
		want bool
	}{
		{"8.8.8.8", true},
		{"223.5.5.5", true},
		{"119.29.29.29", true},
		{"2001:4860:4860::8888", true},
		{"2400:3200::1", true},

		// fake-ip（mihomo/Clash 198.18.0.0/15）
		{"198.18.0.1", false},
		{"198.18.255.255", false},
		{"198.19.0.1", false},
		{"198.19.255.255", false},
		{"198.20.0.1", true}, // 网段外

		// 回环
		{"127.0.0.1", false},
		{"127.255.255.254", false},
		{"::1", false},

		// 链路本地 / 未指定 / 组播 / 广播
		{"169.254.1.1", false},
		{"fe80::1", false},
		{"0.0.0.0", false},
		{"::", false},
		{"224.0.0.1", false},
		{"239.255.255.250", false},
		{"ff02::1", false},
		{"255.255.255.255", false},
		{"", false},
	}
	for _, c := range cases {
		ip := net.ParseIP(c.ip)
		if got := validResolvedIP(ip); got != c.want {
			t.Errorf("validResolvedIP(%q) = %v，期望 %v", c.ip, got, c.want)
		}
	}
	if validResolvedIP(nil) {
		t.Error("validResolvedIP(nil) 应为 false")
	}
}

func TestPickServerIPs(t *testing.T) {
	ips := []net.IP{
		net.ParseIP("198.18.0.1"), // fake-ip 丢弃
		net.ParseIP("8.8.8.8"),
		net.ParseIP("8.8.8.8"), // 去重
		net.ParseIP("223.5.5.5"),
		net.ParseIP("2001:4860:4860::8888"),
		net.ParseIP("2001:4860:4860::8844"),
		net.ParseIP("127.0.0.1"),
	}
	got := pickServerIPs(ips)
	if len(got) != maxAddrsPerHost {
		t.Fatalf("同一主机最多保留 %d 个地址，实际 %d：%v", maxAddrsPerHost, len(got), got)
	}
	// 优先 IPv4
	if got[0].To4() == nil || got[1].To4() == nil {
		t.Fatalf("应优先保留 IPv4 地址，实际 %v", got)
	}
	if got[0].String() == got[1].String() {
		t.Fatalf("结果未去重：%v", got)
	}
}

func TestPickServerIPsAllInvalid(t *testing.T) {
	got := pickServerIPs([]net.IP{net.ParseIP("198.18.0.2"), net.ParseIP("127.0.0.1")})
	if len(got) != 0 {
		t.Fatalf("非法地址应全部过滤，实际 %v", got)
	}
}

func TestParseDNSServers(t *testing.T) {
	got := parseDNSServers("223.5.5.5, 119.29.29.29:53 , 2001:4860:4860::8888, ")
	want := []string{"223.5.5.5:53", "119.29.29.29:53", "[2001:4860:4860::8888]:53"}
	if len(got) != len(want) {
		t.Fatalf("期望 %v，实际 %v", want, got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("第 %d 项期望 %q，实际 %q（全部：%v）", i, want[i], got[i], got)
		}
	}
	if got := parseDNSServers(""); len(got) == 0 {
		t.Fatal("空配置应回落到默认 DNS")
	}
}

func TestNormalizeServerSpec(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"stun.miwifi.com:3478", "stun.miwifi.com:3478", true},
		{"stun.l.google.com", "stun.l.google.com:3478", true},
		{"1.2.3.4", "1.2.3.4:3478", true},
		{"2001:db8::1", "[2001:db8::1]:3478", true},
		{"[2001:db8::1]:3478", "[2001:db8::1]:3478", true},
		{"", "", false},
		{":3478", "", false},
		{"host:0", "", false},
		{"host:99999", "", false},
	}
	for _, c := range cases {
		got, ok := normalizeServerSpec(c.in)
		if ok != c.ok || got != c.want {
			t.Errorf("normalizeServerSpec(%q) = (%q,%v)，期望 (%q,%v)", c.in, got, ok, c.want, c.ok)
		}
	}
}
