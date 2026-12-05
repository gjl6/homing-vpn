package main

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

func TestAddressFromCIDR(t *testing.T) {
	cases := []struct{ in, want string }{
		{"10.8.0.0/24", "10.8.0.1/24"},
		{" 10.8.0.0/24 ", "10.8.0.1/24"},
		{"192.168.50.0/16", "192.168.0.1/16"},
		{"10.8.0.0/30", "10.8.0.1/30"},
		{"10.8.0.0/32", ""}, // /32 没有可用主机地址
		{"", ""},
		{"not-a-cidr", ""},
		{"fdcc:ad94:bacf:61a4::/112", ""}, // 仅支持 IPv4
	}
	for _, c := range cases {
		if got := addressFromCIDR(c.in); got != c.want {
			t.Fatalf("addressFromCIDR(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestNextIPsFrom(t *testing.T) {
	const v6base = "fdcc:ad94:bacf:61a4::cafe:0/112"

	t.Run("空地址池从网络地址+2开始", func(t *testing.T) {
		v4, v6 := nextIPsFrom(nil, "10.8.0.0/24", v6base)
		if v4 != "10.8.0.2" {
			t.Fatalf("v4 = %q, want 10.8.0.2", v4)
		}
		if v6 != "fdcc:ad94:bacf:61a4::cafe:2" {
			t.Fatalf("v6 = %q", v6)
		}
	})

	t.Run("跳过已占用末位", func(t *testing.T) {
		clients := []Client{{IPv4: "10.8.0.2"}, {IPv4: "10.8.0.3"}, {IPv4: "10.8.0.9"}}
		v4, v6 := nextIPsFrom(clients, "10.8.0.0/24", v6base)
		if v4 != "10.8.0.4" {
			t.Fatalf("v4 = %q, want 10.8.0.4", v4)
		}
		if v6 != "fdcc:ad94:bacf:61a4::cafe:4" {
			t.Fatalf("v6 = %q", v6)
		}
	})

	t.Run("跟随自定义网段", func(t *testing.T) {
		v4, v6 := nextIPsFrom(nil, "192.168.50.0/24", "fdcc:ad94:bacf:61a4:1::/112")
		if v4 != "192.168.50.2" {
			t.Fatalf("v4 = %q, want 192.168.50.2", v4)
		}
		if v6 != "fdcc:ad94:bacf:61a4:1::2" {
			t.Fatalf("v6 = %q", v6)
		}
	})

	t.Run("网段非法时回落到默认网段", func(t *testing.T) {
		v4, _ := nextIPsFrom(nil, "", "not-a-cidr")
		if v4 != "10.8.0.2" {
			t.Fatalf("v4 = %q, want 10.8.0.2", v4)
		}
	})

	t.Run("地址池耗尽返回空", func(t *testing.T) {
		var clients []Client
		for i := 2; i < 254; i++ {
			clients = append(clients, Client{IPv4: "10.8.0." + strconv.Itoa(i)})
		}
		v4, v6 := nextIPsFrom(clients, "10.8.0.0/24", v6base)
		if v4 != "" || v6 != "" {
			t.Fatalf("地址池应耗尽，got v4=%q v6=%q", v4, v6)
		}
	})
}

func TestLastOctet(t *testing.T) {
	cases := []struct {
		in   string
		want int
	}{
		{"10.8.0.5", 5},
		{"10.8.0.0", 0},
		{"abc", 0},
		{"", 0},
	}
	for _, c := range cases {
		if got := lastOctet(c.in); got != c.want {
			t.Fatalf("lastOctet(%q) = %d, want %d", c.in, got, c.want)
		}
	}
}

func TestParseTunnelIPv4CIDR(t *testing.T) {
	if n, err := parseTunnelIPv4CIDR("10.8.0.0/24"); err != nil || n.String() != "10.8.0.0/24" {
		t.Fatalf("合法网段被拒绝: n=%v err=%v", n, err)
	}
	// 主机位会被规范化清零。
	if n, err := parseTunnelIPv4CIDR("192.168.1.5/24"); err != nil || n.String() != "192.168.1.0/24" {
		t.Fatalf("规范化失败: n=%v err=%v", n, err)
	}
	for _, bad := range []string{"10.8.0.0/8", "10.8.0.0/31", "0.0.0.0/0", "fdcc::/112", "10.8.0.0", ""} {
		if _, err := parseTunnelIPv4CIDR(bad); err == nil {
			t.Fatalf("非法网段 %q 未被拒绝", bad)
		}
	}
}

func TestWriteFileAtomic(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nested", "core-port")
	if err := writeFileAtomic(path, []byte("51820\n"), 0o644); err != nil {
		t.Fatalf("首次原子写失败: %v", err)
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "51820\n" {
		t.Fatalf("读回内容 = %q, err=%v", string(b), err)
	}
	if err := writeFileAtomic(path, []byte("51821\n"), 0o644); err != nil {
		t.Fatalf("覆盖原子写失败: %v", err)
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "51821\n" {
		t.Fatalf("覆盖后内容 = %q, err=%v", string(b), err)
	}
	// 同目录不应残留半成品临时文件。
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatalf("读目录失败: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("目录中残留临时文件: %d 项", len(entries))
	}
}

func TestSyncCorePortFile(t *testing.T) {
	oldPath := *dataPath
	defer func() { *dataPath = oldPath }()
	dir := t.TempDir()
	*dataPath = filepath.Join(dir, "core.json")

	syncCorePortFile(0) // 0 表示未知端口，不应写文件
	if _, err := os.Stat(filepath.Join(dir, "core-port")); !os.IsNotExist(err) {
		t.Fatalf("端口 0 不应写 core-port")
	}
	syncCorePortFile(51820)
	if b, err := os.ReadFile(filepath.Join(dir, "core-port")); err != nil || string(b) != "51820\n" {
		t.Fatalf("core-port 内容 = %q, err=%v", string(b), err)
	}
	syncCorePortFile(51821)
	if b, _ := os.ReadFile(filepath.Join(dir, "core-port")); string(b) != "51821\n" {
		t.Fatalf("端口变更后内容 = %q", string(b))
	}
	// 内容一致时不应重写（通过 mtime 判断比较脆弱，这里只验证内容保持正确）。
	syncCorePortFile(51821)
	if b, _ := os.ReadFile(filepath.Join(dir, "core-port")); string(b) != "51821\n" {
		t.Fatalf("重复同步后内容 = %q", string(b))
	}
}

func TestDetectDefaultGatewayRouteParsing(t *testing.T) {
	// routeIPv4 使用小端十六进制；只测解析本身，不依赖真实路由表。
	if got, ok := routeIPv4("0101A8C0"); !ok || got != "192.168.1.1" {
		t.Fatalf("routeIPv4 = %q ok=%v, want 192.168.1.1", got, ok)
	}
	if _, ok := routeIPv4("xyz"); ok {
		t.Fatalf("非法路由字段应返回 false")
	}
}
