package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// writeTestFile 在测试目录写文件（自动创建父目录）。
func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("创建测试目录失败：%v", err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("写测试文件失败：%v", err)
	}
}

// probeHeartbeat 用“心跳文件不存在”的目录探测，用于验证出口门控。
func probeHeartbeat(t *testing.T, spec componentSpec, dataDir string) ProbeResult {
	t.Helper()
	healthDir := filepath.Join(dataDir, "health")
	if err := os.MkdirAll(healthDir, 0o755); err != nil {
		t.Fatalf("创建健康目录失败：%v", err)
	}
	return probe(context.Background(), spec, healthDir, dataDir, time.Now())
}

// TestEgressGateDisabled 验证出口未启用时 plumb/proxy 都按健康空闲处理。
func TestEgressGateDisabled(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, filepath.Join(dir, "egress.json"), `{"enabled":false,"mode":"remote"}`)

	for _, spec := range []componentSpec{
		{Name: "plumb", Kind: probeKindHeartbeat, File: "plumb.json", MaxAge: 45 * time.Second, Require: requireEgress},
		{Name: "proxy", Kind: probeKindHeartbeat, File: "proxy.json", MaxAge: 30 * time.Second, Require: requireRemote},
	} {
		res := probeHeartbeat(t, spec, dir)
		if !res.OK {
			t.Fatalf("出口未启用时 %s 应为健康空闲，实际 %+v", spec.Name, res)
		}
		if !strings.Contains(res.Detail, "出口未启用") {
			t.Fatalf("%s 的 detail 应说明出口未启用，实际 %q", spec.Name, res.Detail)
		}
	}
}

// TestEgressGateProxyInTunMode 验证本机 TUN 模式不需要 homing-proxy。
func TestEgressGateProxyInTunMode(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, filepath.Join(dir, "egress.json"), `{"enabled":true,"mode":"tun"}`)

	proxy := componentSpec{Name: "proxy", Kind: probeKindHeartbeat, File: "proxy.json", MaxAge: 30 * time.Second, Require: requireRemote}
	res := probeHeartbeat(t, proxy, dir)
	if !res.OK || !strings.Contains(res.Detail, "TUN") {
		t.Fatalf("tun 模式下 proxy 应跳过探测，实际 %+v", res)
	}

	// plumb 在 tun 模式下仍然需要（策略路由要生效），心跳缺失应判失败。
	plumb := componentSpec{Name: "plumb", Kind: probeKindHeartbeat, File: "plumb.json", MaxAge: 45 * time.Second, Require: requireEgress}
	if res := probeHeartbeat(t, plumb, dir); res.OK {
		t.Fatalf("tun 模式下 plumb 心跳缺失应判失败，实际 %+v", res)
	}
}

// TestEgressGateRemoteModeEnforced 验证 remote 模式下 plumb/proxy 心跳都被严格要求。
func TestEgressGateRemoteModeEnforced(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, filepath.Join(dir, "egress.json"), `{"enabled":true,"mode":"remote"}`)
	for _, spec := range []componentSpec{
		{Name: "plumb", Kind: probeKindHeartbeat, File: "plumb.json", MaxAge: 45 * time.Second, Require: requireEgress},
		{Name: "proxy", Kind: probeKindHeartbeat, File: "proxy.json", MaxAge: 30 * time.Second, Require: requireRemote},
	} {
		if res := probeHeartbeat(t, spec, dir); res.OK {
			t.Fatalf("remote 模式下 %s 心跳缺失应判失败，实际 %+v", spec.Name, res)
		}
	}
}

// TestEgressGateCorruptConfig 验证配置损坏时退回严格探测（不掩盖故障）。
func TestEgressGateCorruptConfig(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, filepath.Join(dir, "egress.json"), `{not json`)
	spec := componentSpec{Name: "plumb", Kind: probeKindHeartbeat, File: "plumb.json", MaxAge: 45 * time.Second, Require: requireEgress}
	if res := probeHeartbeat(t, spec, dir); res.OK {
		t.Fatalf("配置损坏时应继续严格探测并判失败，实际 %+v", res)
	}
}

// TestEgressStateMissingFiles 验证从未配置出口时视为未启用。
func TestEgressStateMissingFiles(t *testing.T) {
	dir := t.TempDir()
	enabled, mode, known := egressState(dir)
	if !known || enabled || mode != "tun" {
		t.Fatalf("无配置文件应为 known=true enabled=false mode=tun，实际 known=%v enabled=%v mode=%q", known, enabled, mode)
	}
}

// TestEgressStateLegacyEnv 验证升级兼容：只读旧版 egress.env。
func TestEgressStateLegacyEnv(t *testing.T) {
	cases := []struct {
		name    string
		content string
		enabled bool
		mode    string
	}{
		{"启用 remote", "EGRESS_ENABLED=1\nEGRESS_MODE=remote\n", true, "remote"},
		{"启用 tun", "EGRESS_ENABLED=1\nEGRESS_MODE=tun\n", true, "tun"},
		{"未启用", "EGRESS_ENABLED=0\nEGRESS_MODE=remote\n", false, "remote"},
		{"只有注释", "# 由 homing-admin 生成\n", false, "tun"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeTestFile(t, filepath.Join(dir, "egress.env"), tc.content)
			enabled, mode, known := egressState(dir)
			if !known || enabled != tc.enabled || mode != tc.mode {
				t.Fatalf("legacy env 解析不符：known=%v enabled=%v mode=%q，期望 enabled=%v mode=%q",
					known, enabled, mode, tc.enabled, tc.mode)
			}
		})
	}
}

// TestEgressStateJSONWins 验证 egress.json 优先于旧版 egress.env。
func TestEgressStateJSONWins(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, filepath.Join(dir, "egress.json"), `{"enabled":true,"mode":"tun"}`)
	writeTestFile(t, filepath.Join(dir, "egress.env"), "EGRESS_ENABLED=1\nEGRESS_MODE=remote\n")
	enabled, mode, known := egressState(dir)
	if !known || !enabled || mode != "tun" {
		t.Fatalf("egress.json 应优先：known=%v enabled=%v mode=%q", known, enabled, mode)
	}
}
