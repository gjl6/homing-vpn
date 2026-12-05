//go:build windows

package discovery

import (
	"context"
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"

	"homing/client-win/internal/profile"
)

const testPrivateKey = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="
const testPublicKey = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg="

func testProfile(t *testing.T, preferred, dns string) *profile.Profile {
	t.Helper()
	raw := `{"privateKey":"` + testPrivateKey + `","peers":[{"publicKey":"` + testPublicKey + `"}],
		"discovery":{"record":"vpn.example.com","preferred":"` + preferred + `","dns":"` + dns + `"}}`
	p, err := profile.Parse([]byte(raw))
	if err != nil {
		t.Fatalf("profile: %v", err)
	}
	return p
}

func TestParseTXT(t *testing.T) {
	for _, tc := range []struct {
		txt    string
		v4, v6 string
		ts     string
		ok     bool
	}{
		{"v1;v4=203.0.113.10:9612;v6=[2001:db8::10]:51820;ts=2026-11-20T05:09:32Z", "203.0.113.10:9612", "[2001:db8::10]:51820", "2026-11-20T05:09:32Z", true},
		{"v1;v4=203.0.113.10:9612", "203.0.113.10:9612", "", "", true},
		{"v2;v4=1.2.3.4:1", "1.2.3.4:1", "", "", true},
		{"hello world", "", "", "", false},
		{"", "", "", "", false},
		{"v1", "", "", "", true},
	} {
		v4, v6, ts, ok := ParseTXT(tc.txt)
		if v4 != tc.v4 || v6 != tc.v6 || ts != tc.ts || ok != tc.ok {
			t.Errorf("ParseTXT(%q) = %q,%q,%q,%v; want %q,%q,%q,%v",
				tc.txt, v4, v6, ts, ok, tc.v4, tc.v6, tc.ts, tc.ok)
		}
	}
}

func TestChoose(t *testing.T) {
	p := testProfile(t, "auto", "")
	r := Result{V4: "1.1.1.1:51820", V6: "[2001:db8::1]:51820"}
	if got := Choose(p, r, false); got != r.V4 {
		t.Errorf("auto/no-v6 = %q", got)
	}
	if got := Choose(p, r, true); got != r.V6 {
		t.Errorf("auto/v6 = %q", got)
	}

	for pref, want := range map[string]struct{ withV6, noV6 string }{
		"v4":      {"1.1.1.1:51820", "1.1.1.1:51820"},
		"v6":      {"[2001:db8::1]:51820", "1.1.1.1:51820"},
		"v4,v6":   {"1.1.1.1:51820", "1.1.1.1:51820"},
		"v6,v4":   {"[2001:db8::1]:51820", "1.1.1.1:51820"},
		"v4-only": {"1.1.1.1:51820", "1.1.1.1:51820"},
		"v6-only": {"[2001:db8::1]:51820", ""},
	} {
		p := testProfile(t, pref, "")
		if got := Choose(p, r, true); got != want.withV6 {
			t.Errorf("pref=%s withV6: got %q want %q", pref, got, want.withV6)
		}
		if got := Choose(p, r, false); got != want.noV6 {
			t.Errorf("pref=%s noV6: got %q want %q", pref, got, want.noV6)
		}
	}
	// 偏好 v6 但公告板只有 v4
	p = testProfile(t, "v6", "")
	if got := Choose(p, Result{V4: "1.1.1.1:1"}, true); got != "1.1.1.1:1" {
		t.Errorf("v6 prefer fallback to v4 = %q", got)
	}
}

func TestAlternate(t *testing.T) {
	p := testProfile(t, "auto", "")
	r := Result{V4: "1.1.1.1:51820", V6: "[2001:db8::1]:51820"}
	if got := Alternate(p, r, r.V4, false); got != "" {
		t.Errorf("no v6 alternate should be empty, got %q", got)
	}
	if got := Alternate(p, r, r.V4, true); got != r.V6 {
		t.Errorf("alternate = %q", got)
	}
	if got := Alternate(p, r, r.V6, true); got != r.V4 {
		t.Errorf("alternate = %q", got)
	}
}

func TestEndpointIsIPv6(t *testing.T) {
	for ep, want := range map[string]bool{
		"1.1.1.1:51820":         false,
		"[2001:db8::1]:51820":   true,
		"2001:db8::1":           true,
		"vpn.example.com:51820": false,
		"":                      false,
		"203.0.113.5:1":         false,
	} {
		if got := EndpointIsIPv6(ep); got != want {
			t.Errorf("EndpointIsIPv6(%q)=%v want %v", ep, got, want)
		}
	}
}

func TestDNSServersPriority(t *testing.T) {
	p := testProfile(t, "auto", "192.0.2.53")
	got := DNSServers(p, []string{"192.168.1.1", "192.0.2.53", "8.8.8.8:5353"})
	if len(got) != 5 {
		t.Fatalf("dns servers = %v", got)
	}
	if got[0] != "192.0.2.53:53" {
		t.Errorf("profile DNS should come first: %v", got)
	}
	if got[1] != "192.168.1.1:53" {
		t.Errorf("physical DNS second: %v", got)
	}
	if got[2] != "8.8.8.8:5353" {
		t.Errorf("custom port kept: %v", got)
	}
	// 公共兜底 + 去重
	if got[3] != "223.5.5.5:53" || got[4] != "119.29.29.29:53" {
		t.Errorf("public fallback dns missing: %v", got)
	}
	// 127.x 被跳过
	got = DNSServers(nil, []string{"127.0.0.1", "10.0.0.1"})
	for _, d := range got {
		if strings.HasPrefix(d, "127.") {
			t.Errorf("loopback DNS should be skipped: %v", got)
		}
	}
}

func TestHasGlobalIPv6Smoke(t *testing.T) {
	// 只断言不 panic 且结果稳定。
	a := HasGlobalIPv6()
	b := HasGlobalIPv6()
	if a != b {
		t.Errorf("HasGlobalIPv6 unstable: %v vs %v", a, b)
	}
}

// fakeDNS 是一个最小 DNS 服务器：对任意 A/TXT 查询都返回一条 TXT。
func fakeDNS(t *testing.T, txt string) (addr string, stop func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	go func() {
		buf := make([]byte, 1500)
		for {
			n, peer, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			q := append([]byte(nil), buf[:n]...)
			resp, err := buildTXTResponse(q, txt)
			if err != nil {
				continue
			}
			_, _ = pc.WriteTo(resp, peer)
		}
	}()
	return pc.LocalAddr().String(), func() { _ = pc.Close() }
}

// buildTXTResponse 解析查询并构造一条 TXT 应答（标准 DNS 报文，无压缩名）。
func buildTXTResponse(query []byte, txt string) ([]byte, error) {
	if len(query) < 12 {
		return nil, context.Canceled
	}
	qdcount := int(binary.BigEndian.Uint16(query[4:6]))
	if qdcount < 1 {
		return nil, context.Canceled
	}
	// 找问题段结尾（name + 4 字节）
	off := 12
	for off < len(query) && query[off] != 0 {
		if query[off]&0xc0 != 0 {
			return nil, context.Canceled
		}
		off += int(query[off]) + 1
	}
	if off+5 > len(query) {
		return nil, context.Canceled
	}
	question := query[12 : off+5] // name + type + class
	out := make([]byte, 0, len(question)+64)
	out = append(out, query[0], query[1]) // ID
	out = append(out, 0x81, 0x80)         // QR=1 RD=1 RA=1 NOERROR
	out = append(out, 0, 1)               // QDCOUNT
	out = append(out, 0, 1)               // ANCOUNT
	out = append(out, 0, 0)               // NSCOUNT
	out = append(out, 0, 0)               // ARCOUNT
	out = append(out, question...)
	out = append(out, 0xc0, 0x0c) // 指向问题里的名字
	out = append(out, 0, 16)      // TXT
	out = append(out, 0, 1)       // IN
	out = append(out, 0, 0, 0, 60)
	// rdata：若干 length-prefixed 字符串
	var rdata []byte
	rest := []byte(txt)
	for len(rest) > 0 {
		n := len(rest)
		if n > 255 {
			n = 255
		}
		rdata = append(rdata, byte(n))
		rdata = append(rdata, rest[:n]...)
		rest = rest[n:]
	}
	var rdlen [2]byte
	binary.BigEndian.PutUint16(rdlen[:], uint16(len(rdata)))
	out = append(out, rdlen[:]...)
	out = append(out, rdata...)
	return out, nil
}

func TestResolveTXTWithFakeDNSServer(t *testing.T) {
	txt := "v1;v4=203.0.113.10:9612;v6=[2001:db8::10]:51820;ts=2026-11-20T05:09:32Z"
	addr, stop := fakeDNS(t, txt)
	defer stop()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	got, err := ResolveTXT(ctx, "vpn.example.com", addr, Options{})
	if err != nil {
		t.Fatalf("ResolveTXT: %v", err)
	}
	if len(got) != 1 || got[0] != txt {
		t.Fatalf("txt = %v", got)
	}
}

// fakeResolve 构造一个按服务器返回不同结果的 Resolve 注入。
func fakeResolve(byPeer map[string][]string) func(ctx context.Context, record, server string, opts Options) ([]string, error) {
	return func(ctx context.Context, record, server string, opts Options) ([]string, error) {
		if v, ok := byPeer[server]; ok {
			if v == nil {
				return nil, context.DeadlineExceeded
			}
			return v, nil
		}
		return nil, context.DeadlineExceeded
	}
}

func TestFetchParsesTXTAndSkipsBrokenServer(t *testing.T) {
	p := testProfile(t, "auto", "")
	txt := "v1;v4=203.0.113.10:9612;v6=[2001:db8::10]:51820;ts=ts1"
	var bypassCalled int
	fetch := func(ctx context.Context, record, server string, opts Options) ([]string, error) {
		switch server {
		case "192.168.1.1:53":
			return nil, context.DeadlineExceeded
		case "223.5.5.5:53":
			return []string{"not a homing record", txt}, nil
		}
		return nil, context.DeadlineExceeded
	}
	res := Fetch(p, Options{
		DNSServers: []string{"192.168.1.1:53", "223.5.5.5:53"},
		Resolve:    fetch,
		Bypass: func(ip net.IP) (func(), error) {
			bypassCalled++
			return func() { bypassCalled++ }, nil
		},
	})
	if res.Error != "" {
		t.Fatalf("Fetch error: %s", res.Error)
	}
	if res.V4 != "203.0.113.10:9612" || res.V6 != "[2001:db8::10]:51820" || res.TS != "ts1" {
		t.Fatalf("result = %+v", res)
	}
	if res.Source != "223.5.5.5:53" {
		t.Errorf("source = %q", res.Source)
	}
	if bypassCalled != 4 { // 两个服务器各一次 add+cleanup
		t.Errorf("bypass calls = %d", bypassCalled)
	}
}

func TestFetchErrorsWhenNoTXT(t *testing.T) {
	p := testProfile(t, "auto", "")
	res := Fetch(p, Options{
		DNSServers: []string{"1.1.1.1:53"},
		Resolve:    fakeResolve(map[string][]string{"1.1.1.1:53": {"garbage"}}),
	})
	if res.Error == "" || !strings.Contains(res.Error, "没有可识别的") {
		t.Fatalf("error = %q", res.Error)
	}
}

func TestFetchNoRecord(t *testing.T) {
	p, err := profile.Parse([]byte(`{"privateKey":"` + testPrivateKey + `","peers":[{"publicKey":"` + testPublicKey + `"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	res := Fetch(p, Options{})
	if res.Error == "" {
		t.Fatal("expected error when discovery.record missing")
	}
}
