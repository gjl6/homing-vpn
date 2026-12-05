package profile

import (
	"strings"
	"testing"
)

const testPrivateKey = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="
const testPublicKey = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg="
const testPSK = "FpCyhws9cxwWoV4xELtfJvjJN+zQVRPISllRWgeopVE="

const sampleJSON = `{
  "format": "homing-profile/1",
  "name": "家里",
  "privateKey": "` + testPrivateKey + `",
  "addresses": ["10.8.0.5/32", "fdcc:ad94:bacf:61a4::cafe:5/128"],
  "mtu": 1420,
  "dns": ["192.168.1.1"],
  "peers": [{
    "publicKey": "` + testPublicKey + `",
    "presharedKey": "` + testPSK + `",
    "allowedIps": ["0.0.0.0/0", "::/0"],
    "endpoint": "203.0.113.10:9612",
    "persistentKeepalive": 25
  }],
  "discovery": {"enabled": true, "record": "vpn.example.com", "autoFollow": true, "preferred": "auto", "interval": 30},
  "endpoints": ["203.0.113.10:9612", "192.168.1.10:51830"],
  "selfApi": "http://10.8.0.1:51822"
}`

const sampleConf = `[Interface]
PrivateKey = ` + testPrivateKey + `
Address = 10.8.0.5/32, fdcc:ad94:bacf:61a4::cafe:5/128
DNS = 192.168.1.1, 223.5.5.5
MTU = 1400
# homing:discovery.record=vpn.example.com
# homing:endpoints=203.0.113.10:9612,192.168.1.10:51830
# homing:probe.interval=15
# homing:probe.softgrace=45

[Peer]
PublicKey = ` + testPublicKey + `
PresharedKey = ` + testPSK + `
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 203.0.113.10:9612
PersistentKeepalive = 25
`

func TestParseJSON(t *testing.T) {
	p, err := Parse([]byte(sampleJSON))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if p.Name != "家里" {
		t.Errorf("Name = %q", p.Name)
	}
	if p.MTU != 1420 {
		t.Errorf("MTU = %d", p.MTU)
	}
	if len(p.Peers) != 1 || p.Peers[0].Endpoint != "203.0.113.10:9612" {
		t.Errorf("peers = %+v", p.Peers)
	}
	if p.Peers[0].PersistentKeepalive != 25 {
		t.Errorf("keepalive = %d", p.Peers[0].PersistentKeepalive)
	}
	if !p.Discovery.Enabled || p.Discovery.Record != "vpn.example.com" {
		t.Errorf("discovery = %+v", p.Discovery)
	}
	if p.Probe.Interval != 10 || p.Probe.Port != 51824 || p.Probe.Host != "10.8.0.1" {
		t.Errorf("probe defaults = %+v", p.Probe)
	}
	if p.EffectiveSelfAPI() != "http://10.8.0.1:51822" {
		t.Errorf("selfApi = %q", p.EffectiveSelfAPI())
	}
	if got := p.CandidateEndpoints(); len(got) != 2 || got[0] != "203.0.113.10:9612" || got[1] != "192.168.1.10:51830" {
		t.Errorf("candidates = %v", got)
	}
	if !p.HasAddressFamily(false) || !p.HasAddressFamily(true) {
		t.Errorf("address family detection wrong")
	}
}

func TestParseConfWithMetadata(t *testing.T) {
	p, err := Parse([]byte(sampleConf))
	if err != nil {
		t.Fatalf("Parse conf: %v", err)
	}
	if p.MTU != 1400 {
		t.Errorf("MTU = %d", p.MTU)
	}
	if len(p.DNS) != 2 || p.DNS[1] != "223.5.5.5" {
		t.Errorf("DNS = %v", p.DNS)
	}
	if len(p.Peers) != 1 {
		t.Fatalf("peers = %d", len(p.Peers))
	}
	if p.Peers[0].PresharedKey != testPSK {
		t.Errorf("psk = %q", p.Peers[0].PresharedKey)
	}
	if !p.Discovery.Enabled || p.Discovery.Record != "vpn.example.com" || !p.Discovery.AutoFollow {
		t.Errorf("discovery = %+v", p.Discovery)
	}
	if len(p.Endpoints) != 2 {
		t.Errorf("endpoints = %v", p.Endpoints)
	}
	if p.Probe.Interval != 15 || p.Probe.SoftGrace != 45 {
		t.Errorf("probe = %+v", p.Probe)
	}
}

func TestParseRejectsUnknownFormat(t *testing.T) {
	_, err := Parse([]byte(`{"format":"homing-profile/9","privateKey":"` + testPrivateKey + `","peers":[{"publicKey":"` + testPublicKey + `"}]}`))
	if err == nil || !strings.Contains(err.Error(), "不认识的配置格式") {
		t.Fatalf("err = %v", err)
	}
}

func TestParseRejectsBadKey(t *testing.T) {
	_, err := Parse([]byte(`{"privateKey":"c2hvcnQ=","peers":[{"publicKey":"` + testPublicKey + `"}]}`))
	if err == nil || !strings.Contains(err.Error(), "privateKey") {
		t.Fatalf("err = %v", err)
	}
}

func TestParseRejectsEmpty(t *testing.T) {
	if _, err := Parse([]byte("   ")); err == nil {
		t.Fatal("expected error for empty input")
	}
	if _, err := Parse([]byte("hello")); err == nil {
		t.Fatal("expected error for unknown format")
	}
}

func TestNormalizeDefaults(t *testing.T) {
	p, err := Parse([]byte(`{"privateKey":"` + testPrivateKey + `","peers":[{"publicKey":"` + testPublicKey + `"}]}`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if p.Name == "" {
		t.Error("name should default to non-empty")
	}
	if p.MTU != 1420 {
		t.Errorf("MTU = %d", p.MTU)
	}
	if got := p.Peers[0].AllowedIPs; len(got) != 2 || got[0] != "0.0.0.0/0" || got[1] != "::/0" {
		t.Errorf("allowedIps default = %v", got)
	}
	if p.Discovery.Enabled {
		t.Error("discovery should be disabled when no record")
	}
	if p.EffectiveSelfAPI() != DefaultSelfAPI {
		t.Errorf("selfApi default = %q", p.EffectiveSelfAPI())
	}
}

func TestNormalizeDiscoveryPreferred(t *testing.T) {
	for in, want := range map[string]string{
		"": "auto", "AUTO": "auto", "v4": "v4", "v6,v4": "v6,v4", "bogus": "auto", "v4-only": "v4-only",
	} {
		p := &Profile{PrivateKey: testPrivateKey, Peers: []Peer{{PublicKey: testPublicKey}}, Discovery: Discovery{Preferred: in}}
		if err := p.Normalize(); err != nil {
			t.Fatalf("normalize: %v", err)
		}
		if p.Discovery.Preferred != want {
			t.Errorf("preferred %q -> %q, want %q", in, p.Discovery.Preferred, want)
		}
	}
}

func TestNormalizeProbeClamp(t *testing.T) {
	p := DefaultProbe()
	p.Interval = 1
	p.IdleInterval = 9999
	p.IdleAfter = 0
	p.Failures = 99
	p.TimeoutMs = 1
	p.RecoveryInterval = 0
	p.SoftGrace = 0
	p.Port = 0
	NormalizeProbe(&p)
	if p.Interval != 10 || p.IdleInterval != 30 || p.IdleAfter != 5 || p.Failures != 1 ||
		p.TimeoutMs != 1500 || p.RecoveryInterval != 5 || p.SoftGrace != 30 || p.Port != 51824 {
		t.Errorf("normalized probe = %+v", p)
	}
}

func TestSummaryAndIsConf(t *testing.T) {
	p, _ := Parse([]byte(sampleJSON))
	s := p.Summary()
	if !strings.Contains(s, "家里") || !strings.Contains(s, "vpn.example.com") {
		t.Errorf("summary = %q", s)
	}
	if !IsConf(sampleConf) || IsConf(sampleJSON) {
		t.Error("IsConf detection wrong")
	}
}
