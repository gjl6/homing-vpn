package main

import (
	"net"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func mustKey(t *testing.T, seed byte) wgtypes.Key {
	t.Helper()
	var raw [wgtypes.KeyLen]byte
	for i := range raw {
		raw[i] = seed + byte(i)
	}
	k, err := wgtypes.NewKey(raw[:])
	if err != nil {
		t.Fatalf("构造测试密钥失败: %v", err)
	}
	return k
}

// testSnapshot 构造一个包含一个启用客户端、一个禁用客户端的期望配置。
func testSnapshot(t *testing.T) (coreSnapshot, deviceExpect, wgtypes.Key, wgtypes.Key) {
	t.Helper()
	priv := mustKey(t, 1)
	pub := mustKey(t, 10)
	psk := mustKey(t, 20)
	snap := coreSnapshot{
		PrivateKey: priv.String(),
		ListenPort: 51820,
		Clients: []Client{
			{
				ID: 1, Name: "phone", PublicKey: pub.String(), PresharedKey: psk.String(),
				IPv4: "10.8.0.2", IPv6: "fdcc:ad94:bacf:61a4::cafe:2",
				Enabled: true, PersistentKeepalive: 25,
			},
			{
				ID: 2, Name: "disabled", PublicKey: mustKey(t, 30).String(),
				IPv4: "10.8.0.3", IPv6: "fdcc:ad94:bacf:61a4::cafe:3",
				Enabled: false, PersistentKeepalive: 25,
			},
		},
	}
	exp, problems := buildDeviceExpect(snap)
	if len(problems) != 0 {
		t.Fatalf("期望状态不应有解析问题: %v", problems)
	}
	return snap, exp, priv, pub
}

func TestBuildDeviceExpect(t *testing.T) {
	_, exp, priv, pub := testSnapshot(t)
	if exp.PrivateKey != priv {
		t.Fatalf("期望私钥不一致")
	}
	if exp.ListenPort != 51820 {
		t.Fatalf("期望端口 = %d", exp.ListenPort)
	}
	if len(exp.Peers) != 1 {
		t.Fatalf("启用客户端应只产生 1 个期望 peer，got %d", len(exp.Peers))
	}
	got, ok := exp.Peers[pub.String()]
	if !ok {
		t.Fatalf("期望 peer 中缺少启用客户端")
	}
	if got.Keepalive != 25*time.Second {
		t.Fatalf("keepalive = %v", got.Keepalive)
	}
	wantIPs := []string{"10.8.0.2/32", "fdcc:ad94:bacf:61a4::cafe:2/128"}
	if keys := ipNetKeys(got.AllowedIPs); !sameStringSlice(keys, wantIPs) {
		t.Fatalf("allowedIPs = %v, want %v", keys, wantIPs)
	}

	t.Run("非法公钥只记录问题不中断", func(t *testing.T) {
		snap := coreSnapshot{
			PrivateKey: priv.String(),
			ListenPort: 51820,
			Clients: []Client{
				{ID: 3, Name: "bad", PublicKey: "not-a-key", IPv4: "10.8.0.4", IPv6: "fdcc::4", Enabled: true},
				{ID: 4, Name: "good", PublicKey: mustKey(t, 40).String(), IPv4: "10.8.0.5", IPv6: "fdcc::5", Enabled: true},
			},
		}
		exp, problems := buildDeviceExpect(snap)
		if len(problems) != 1 {
			t.Fatalf("应记录 1 个问题，got %v", problems)
		}
		if len(exp.Peers) != 1 {
			t.Fatalf("合法客户端仍应产生期望 peer，got %d", len(exp.Peers))
		}
	})
}

func sameStringSlice(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// deviceFromExpect 根据期望状态构造“已经正确”的内核设备，便于逐项制造漂移。
func deviceFromExpect(exp deviceExpect) *wgtypes.Device {
	dev := &wgtypes.Device{
		PrivateKey: exp.PrivateKey,
		PublicKey:  exp.PrivateKey.PublicKey(),
		ListenPort: exp.ListenPort,
	}
	for _, p := range exp.Peers {
		dev.Peers = append(dev.Peers, wgtypes.Peer{
			PublicKey:                   p.PublicKey,
			PresharedKey:                p.PresharedKey,
			PersistentKeepaliveInterval: p.Keepalive,
			AllowedIPs:                  copyIPNets(p.AllowedIPs),
		})
	}
	return dev
}

func findPeerConfig(cfg wgtypes.Config, pub wgtypes.Key) *wgtypes.PeerConfig {
	for i := range cfg.Peers {
		if cfg.Peers[i].PublicKey == pub {
			return &cfg.Peers[i]
		}
	}
	return nil
}

func TestDiffDevice(t *testing.T) {
	_, exp, priv, pub := testSnapshot(t)
	extra := mustKey(t, 99)

	t.Run("完全一致时不下发", func(t *testing.T) {
		cfg, changed := diffDevice(deviceFromExpect(exp), exp)
		if changed || len(cfg.Peers) != 0 || cfg.PrivateKey != nil || cfg.ListenPort != nil {
			t.Fatalf("一致时不应产生修补: changed=%v cfg=%+v", changed, cfg)
		}
	})

	t.Run("端口漂移只改端口", func(t *testing.T) {
		dev := deviceFromExpect(exp)
		dev.ListenPort = 51821
		cfg, changed := diffDevice(dev, exp)
		if !changed || cfg.ListenPort == nil || *cfg.ListenPort != 51820 {
			t.Fatalf("端口漂移未修复: changed=%v cfg=%+v", changed, cfg)
		}
		if cfg.PrivateKey != nil || len(cfg.Peers) != 0 {
			t.Fatalf("不应顺带修改私钥/peer: %+v", cfg)
		}
	})

	t.Run("私钥漂移只改私钥", func(t *testing.T) {
		dev := deviceFromExpect(exp)
		dev.PrivateKey = mustKey(t, 55)
		cfg, changed := diffDevice(dev, exp)
		if !changed || cfg.PrivateKey == nil || *cfg.PrivateKey != priv {
			t.Fatalf("私钥漂移未修复: changed=%v cfg=%+v", changed, cfg)
		}
	})

	t.Run("缺失 peer 用 ReplaceAllowedIPs 新增", func(t *testing.T) {
		dev := &wgtypes.Device{PrivateKey: exp.PrivateKey, ListenPort: exp.ListenPort}
		cfg, changed := diffDevice(dev, exp)
		if !changed || len(cfg.Peers) != 1 {
			t.Fatalf("缺失 peer 未新增: changed=%v peers=%d", changed, len(cfg.Peers))
		}
		pc := cfg.Peers[0]
		if pc.UpdateOnly {
			t.Fatalf("新增 peer 不应 UpdateOnly")
		}
		if !pc.ReplaceAllowedIPs {
			t.Fatalf("新增 peer 应 ReplaceAllowedIPs")
		}
		if len(pc.AllowedIPs) != 2 {
			t.Fatalf("新增 peer allowedIPs = %v", pc.AllowedIPs)
		}
		if pc.PresharedKey == nil || *pc.PresharedKey != exp.Peers[pub.String()].PresharedKey {
			t.Fatalf("新增 peer 未带 PSK")
		}
	})

	t.Run("多余 peer 被删除", func(t *testing.T) {
		dev := deviceFromExpect(exp)
		dev.Peers = append(dev.Peers, wgtypes.Peer{PublicKey: extra})
		cfg, changed := diffDevice(dev, exp)
		if !changed || len(cfg.Peers) != 1 {
			t.Fatalf("多余 peer 未删除: changed=%v cfg=%+v", changed, cfg)
		}
		if !cfg.Peers[0].Remove || cfg.Peers[0].PublicKey != extra {
			t.Fatalf("应删除多余 peer: %+v", cfg.Peers[0])
		}
	})

	t.Run("PSK 漂移 UpdateOnly 修补", func(t *testing.T) {
		dev := deviceFromExpect(exp)
		dev.Peers[0].PresharedKey = mustKey(t, 77)
		cfg, changed := diffDevice(dev, exp)
		if !changed || len(cfg.Peers) != 1 {
			t.Fatalf("PSK 漂移未修补: changed=%v cfg=%+v", changed, cfg)
		}
		pc := cfg.Peers[0]
		if !pc.UpdateOnly || pc.Remove {
			t.Fatalf("已有 peer 应 UpdateOnly: %+v", pc)
		}
		if pc.PresharedKey == nil || *pc.PresharedKey != exp.Peers[pub.String()].PresharedKey {
			t.Fatalf("PSK 修补值不正确")
		}
	})

	t.Run("allowedIPs 漂移 ReplaceAllowedIPs 修补", func(t *testing.T) {
		dev := deviceFromExpect(exp)
		dev.Peers[0].AllowedIPs = dev.Peers[0].AllowedIPs[:1]
		cfg, changed := diffDevice(dev, exp)
		if !changed || len(cfg.Peers) != 1 {
			t.Fatalf("allowedIPs 漂移未修补: changed=%v cfg=%+v", changed, cfg)
		}
		pc := cfg.Peers[0]
		if !pc.UpdateOnly || !pc.ReplaceAllowedIPs || len(pc.AllowedIPs) != 2 {
			t.Fatalf("allowedIPs 修补配置不正确: %+v", pc)
		}
	})

	t.Run("allowedIPs 顺序不同不算漂移", func(t *testing.T) {
		dev := deviceFromExpect(exp)
		ips := dev.Peers[0].AllowedIPs
		dev.Peers[0].AllowedIPs = []net.IPNet{ips[1], ips[0]}
		cfg, changed := diffDevice(dev, exp)
		if changed || len(cfg.Peers) != 0 {
			t.Fatalf("仅顺序不同不应产生修补: changed=%v cfg=%+v", changed, cfg)
		}
	})

	t.Run("keepalive 漂移修补", func(t *testing.T) {
		dev := deviceFromExpect(exp)
		dev.Peers[0].PersistentKeepaliveInterval = 0
		cfg, changed := diffDevice(dev, exp)
		if !changed || len(cfg.Peers) != 1 {
			t.Fatalf("keepalive 漂移未修补: changed=%v cfg=%+v", changed, cfg)
		}
		pc := cfg.Peers[0]
		if !pc.UpdateOnly || pc.PersistentKeepaliveInterval == nil || *pc.PersistentKeepaliveInterval != 25*time.Second {
			t.Fatalf("keepalive 修补不正确: %+v", pc)
		}
	})

	t.Run("期望 keepalive=0 时清除内核值", func(t *testing.T) {
		snap, _, _, pub0 := testSnapshot(t)
		snap.Clients[0].PersistentKeepalive = 0
		exp0, _ := buildDeviceExpect(snap)
		dev := deviceFromExpect(exp0)
		// 模拟内核里残留 25s keepalive。
		dev.Peers = []wgtypes.Peer{{
			PublicKey:                   pub0,
			PresharedKey:                exp0.Peers[pub0.String()].PresharedKey,
			PersistentKeepaliveInterval: 25 * time.Second,
			AllowedIPs:                  copyIPNets(exp0.Peers[pub0.String()].AllowedIPs),
		}}
		cfg, changed := diffDevice(dev, exp0)
		if !changed || len(cfg.Peers) != 1 {
			t.Fatalf("keepalive 归零未修补: changed=%v cfg=%+v", changed, cfg)
		}
		pc := cfg.Peers[0]
		if pc.PersistentKeepaliveInterval == nil || *pc.PersistentKeepaliveInterval != 0 {
			t.Fatalf("期望清除 keepalive，got %+v", pc)
		}
	})
}

func TestSummarizeDevicePatch(t *testing.T) {
	dev := &wgtypes.Device{PrivateKey: mustKey(t, 1), ListenPort: 51821}
	exp := deviceExpect{PrivateKey: mustKey(t, 2), ListenPort: 51820, Peers: map[string]peerExpect{}}
	cfg, changed := diffDevice(dev, exp)
	if !changed {
		t.Fatalf("应产生修补")
	}
	summary := summarizeDevicePatch(cfg)
	for _, want := range []string{"私钥", "端口=51820"} {
		if !strings.Contains(summary, want) {
			t.Fatalf("摘要 %q 缺少 %q", summary, want)
		}
	}
}
