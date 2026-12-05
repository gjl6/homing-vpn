package main

// peer 统计缓存。
//
// 1.3.0 起 /api/client、/api/status 不再在 HTTP handler 里同步跑 wgctrl：
// 后台每 5s 刷新一次缓存（mutex 保护），reconcile 每轮读到设备时也会顺手更新。
// handler 只读缓存，避免管理台轮询时频繁 fork 内核查询。

import (
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// updateStatsFromDevice 用一次内核设备读取结果刷新 peer 统计缓存。
func updateStatsFromDevice(dev *wgtypes.Device) {
	next := make(map[string]peerStat, len(dev.Peers))
	for _, p := range dev.Peers {
		st := peerStat{Rx: p.ReceiveBytes, Tx: p.TransmitBytes, Handshake: p.LastHandshakeTime}
		if p.Endpoint != nil {
			st.Endpoint = p.Endpoint.String()
		}
		next[p.PublicKey.String()] = st
	}
	statMu.Lock()
	stats = next
	statsUpdatedAt = time.Now()
	statsErr = ""
	statMu.Unlock()
	logChangeReset("stats")
}

// refreshStats 从内核读取一次 peer 统计并写缓存；失败只记录错误，保留上一次缓存。
func refreshStats() {
	dev, err := readDevice()
	if err != nil {
		statMu.Lock()
		statsErr = err.Error()
		statMu.Unlock()
		logChange("stats", "刷新 peer 统计失败: %v", err)
		return
	}
	updateStatsFromDevice(dev)
}

// startStatsRefresher 启动后台统计刷新协程：立即刷新一次，之后每 5s 刷新。
func startStatsRefresher() {
	refreshStats()
	go func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for range t.C {
			refreshStats()
		}
	}()
}
