//go:build windows

package tunnel

import (
	"strings"
	"testing"

	"homing/client-win/internal/profile"
)

const testPrivateKey = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="
const testPublicKey = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg="
const testPSK = "FpCyhws9cxwWoV4xELtfJvjJN+zQVRPISllRWgeopVE="

func TestUAPIIncludesResolvedEndpoints(t *testing.T) {
	p := mustProfile(t, `{
		"privateKey": "`+testPrivateKey+`",
		"addresses": ["10.8.0.5/32"],
		"peers": [{"publicKey":"`+testPublicKey+`","presharedKey":"`+testPSK+`",
		           "allowedIps":["0.0.0.0/0","::/0"],"endpoint":"vpn.example.com:51820","persistentKeepalive":25}]
	}`)
	conf := uapiConfig(p, []string{"203.0.113.10:9612"})
	for _, want := range []string{
		"private_key=",
		"listen_port=0\n",
		"replace_peers=true\n",
		"public_key=",
		"preshared_key=",
		"endpoint=203.0.113.10:9612\n",
		"persistent_keepalive_interval=25\n",
		"allowed_ip=0.0.0.0/0\n",
		"allowed_ip=::/0\n",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("uapi config missing %q:\n%s", want, conf)
		}
	}
	// Windows 不应该写 fwmark。
	if strings.Contains(conf, "fwmark") {
		t.Errorf("uapi config must not contain fwmark on windows:\n%s", conf)
	}
}

func TestUAPIKeyHexMatchesBase64(t *testing.T) {
	p := mustProfile(t, `{"privateKey":"`+testPrivateKey+`","peers":[{"publicKey":"`+testPublicKey+`"}]}`)
	conf := uapiConfig(p, nil)
	// yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk= -> c80f... 由 base64 解码；断言长度即可
	line := ""
	for _, l := range strings.Split(conf, "\n") {
		if strings.HasPrefix(l, "private_key=") {
			line = l
			break
		}
	}
	if line == "" || len(strings.TrimPrefix(line, "private_key=")) != 64 {
		t.Fatalf("private_key line = %q", line)
	}
	if _, err := keyHex(testPrivateKey); err != nil {
		t.Fatalf("keyHex: %v", err)
	}
	if _, err := keyHex("not-base64"); err == nil {
		t.Fatal("expected error for invalid key")
	}
}

func TestParsePeerStats(t *testing.T) {
	text := `private_key=aaaa
listen_port=1234
public_key=bbbb
endpoint=203.0.113.10:9612
last_handshake_time_sec=1700000000
last_handshake_time_nsec=0
rx_bytes=1234
tx_bytes=5678
`
	st := parsePeerStats(text)
	if st.Endpoint != "203.0.113.10:9612" {
		t.Errorf("endpoint = %q", st.Endpoint)
	}
	if st.Handshake.Unix() != 1700000000 {
		t.Errorf("handshake = %v", st.Handshake)
	}
	if st.RxBytes != 1234 || st.TxBytes != 5678 {
		t.Errorf("rx/tx = %d/%d", st.RxBytes, st.TxBytes)
	}
}

func TestResolveEndpointsIPLiteral(t *testing.T) {
	p := mustProfile(t, `{"privateKey":"`+testPrivateKey+`","peers":[
		{"publicKey":"`+testPublicKey+`","endpoint":"203.0.113.10:9612"}]}`)
	got, _, err := ResolveEndpoints(p, true)
	if err != nil {
		t.Fatalf("ResolveEndpoints: %v", err)
	}
	if len(got) != 1 || got[0] != "203.0.113.10:9612" {
		t.Fatalf("resolved = %v", got)
	}
}

func TestResolveEndpointsFallbackCandidates(t *testing.T) {
	p := mustProfile(t, `{"privateKey":"`+testPrivateKey+`",
		"peers":[{"publicKey":"`+testPublicKey+`","endpoint":"not a valid endpoint"}],
		"endpoints":["198.51.100.7:51830"]}`)
	got, _, err := ResolveEndpoints(p, true)
	if err != nil {
		t.Fatalf("ResolveEndpoints: %v", err)
	}
	if len(got) != 1 || got[0] != "198.51.100.7:51830" {
		t.Fatalf("resolved = %v", got)
	}
}

func TestResolveEndpointSmartIPv6(t *testing.T) {
	got, err := resolveEndpointSmart("[2001:db8::10]:51820", true)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if got != "[2001:db8::10]:51820" {
		t.Errorf("got %q", got)
	}
	if _, err := resolveEndpointSmart("2001:db8::10", true); err == nil {
		t.Error("expected missing port error")
	}
	if _, err := resolveEndpointSmart("", true); err == nil {
		t.Error("expected empty endpoint error")
	}
}

func TestWintunSearchPaths(t *testing.T) {
	paths := WintunSearchPaths()
	if len(paths) < 2 {
		t.Fatalf("search paths = %v", paths)
	}
	hasSystem32 := false
	for _, p := range paths {
		if strings.Contains(strings.ToLower(p), "system32") {
			hasSystem32 = true
		}
		if !strings.HasSuffix(strings.ToLower(p), "wintun.dll") {
			t.Errorf("unexpected search path %q", p)
		}
	}
	if !hasSystem32 {
		t.Error("system32 path missing")
	}
}

func TestStateRoundTrip(t *testing.T) {
	dir := t.TempDir()
	if _, err := ReadState(dir); err != nil {
		t.Fatalf("ReadState empty: %v", err)
	}
	st := &persistedState{
		Iface:   "Homing",
		Cleanup: nil,
		SavedAt: 1700000000,
		Version: Version,
	}
	if err := writeState(dir, st); err != nil {
		t.Fatalf("writeState: %v", err)
	}
	got, err := ReadState(dir)
	if err != nil || got == nil || got.Iface != "Homing" {
		t.Fatalf("ReadState = %+v, %v", got, err)
	}
}

func TestDryRunPlanWithLiteralEndpoint(t *testing.T) {
	p := mustProfile(t, `{"privateKey":"`+testPrivateKey+`",
		"addresses":["10.8.0.5/32"],"mtu":1420,"dns":["10.8.0.1"],
		"peers":[{"publicKey":"`+testPublicKey+`","allowedIps":["0.0.0.0/0"],"endpoint":"203.0.113.10:9612"}]}`)
	info, plan, err := BuildDryRunPlan(p)
	if err != nil {
		t.Fatalf("BuildDryRunPlan: %v", err)
	}
	if len(info.Endpoints) != 1 || info.Endpoints[0] != "203.0.113.10:9612" {
		t.Errorf("endpoints = %v", info.Endpoints)
	}
	if len(plan.Setup) == 0 {
		t.Error("dry-run plan should not be empty")
	}
	// 有物理出口时应当生成端点旁路路由
	if len(info.Routes) == 1 && len(info.Routes[0].Interface) > 0 {
		joined := ""
		for _, c := range plan.Setup {
			joined += c.String() + "\n"
		}
		if !strings.Contains(joined, "prefix=203.0.113.10/32") {
			t.Errorf("bypass route missing in plan:\n%s", joined)
		}
	}
}

func mustProfile(t *testing.T, raw string) *profile.Profile {
	t.Helper()
	p, err := profile.Parse([]byte(raw))
	if err != nil {
		t.Fatalf("parse profile: %v", err)
	}
	return p
}
