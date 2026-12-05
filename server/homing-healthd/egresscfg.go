package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

// egressConfig 是 /data/egress.json 中 healthd 关心的字段（管理台原子写）。
type egressConfig struct {
	Enabled bool   `json:"enabled"`
	Mode    string `json:"mode"` // tun: 宿主机已有 TUN；remote: 本机透明代理
}

// egressState 返回可选出口的启用状态与模式。
//
// known=false 表示配置不可读或损坏：调用方应退回“按规格直接探测心跳”，
// 宁可多探测也不要因为读不到配置就把故障当成功。
func egressState(dataDir string) (enabled bool, mode string, known bool) {
	data, err := os.ReadFile(filepath.Join(dataDir, "egress.json"))
	if err == nil {
		var cfg egressConfig
		if json.Unmarshal(data, &cfg) != nil {
			return false, "", false
		}
		if strings.TrimSpace(cfg.Mode) == "" {
			cfg.Mode = "tun"
		}
		return cfg.Enabled, cfg.Mode, true
	}
	if !os.IsNotExist(err) {
		return false, "", false
	}
	// 升级兼容：1.3.0 之前只有 /data/egress.env。
	return legacyEgressState(filepath.Join(dataDir, "egress.env"))
}

// legacyEgressState 解析旧版 egress.env 里的 EGRESS_ENABLED / EGRESS_MODE。
// 两个文件都不存在 = 用户从未配置出口，视为未启用（健康空闲）。
func legacyEgressState(path string) (enabled bool, mode string, known bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, "tun", true
		}
		return false, "", false
	}
	mode = "tun"
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(key) {
		case "EGRESS_ENABLED":
			switch strings.ToLower(strings.TrimSpace(val)) {
			case "1", "true", "yes", "on":
				enabled = true
			}
		case "EGRESS_MODE":
			if v := strings.TrimSpace(val); v != "" {
				mode = v
			}
		}
	}
	return enabled, mode, true
}

// egressGate 判断组件是否因“出口未启用/模式不需要”而跳过心跳探测。
//
// 背景：plumb/proxy 属于可选出口，分容器模式下管理台按需 up/stop 容器；
// 未启用时心跳文件不会更新，若仍按规格探测会误判失败并反复 docker restart。
// 返回 gated=true 表示已给出健康空闲结果，调用方不再读取心跳。
func egressGate(spec componentSpec, dataDir string) (res ProbeResult, gated bool) {
	if spec.Require == requireNone {
		return ProbeResult{}, false
	}
	enabled, mode, known := egressState(dataDir)
	if !known {
		// 配置不可读/损坏：按规格继续探测，避免掩盖故障。
		return ProbeResult{}, false
	}
	if !enabled {
		return ProbeResult{OK: true, Detail: "出口未启用，跳过心跳探测"}, true
	}
	if spec.Require == requireRemote && mode != "remote" {
		return ProbeResult{OK: true, Detail: "本机 TUN 模式不需要 homing-proxy，跳过心跳探测"}, true
	}
	return ProbeResult{}, false
}
