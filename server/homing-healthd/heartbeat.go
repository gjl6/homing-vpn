package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// heartbeatFile 是 plumb/proxy 心跳文件的公共字段（各 runner 每轮原子写 /data/health/*.json）。
type heartbeatFile struct {
	Component string `json:"component"`
	OK        bool   `json:"ok"`
	Enabled   bool   `json:"enabled"`
	UpdatedAt string `json:"updatedAt"`
	LastError string `json:"lastError"`
	Applied   bool   `json:"applied"`
	Running   bool   `json:"running"`
}

// readHeartbeat 读取心跳文件并判断新鲜度；任何异常都折算成一次探测失败。
func readHeartbeat(path string, maxAge time.Duration, now time.Time) ProbeResult {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return ProbeResult{Detail: "心跳文件不存在：" + filepath.Base(path)}
		}
		return ProbeResult{Detail: "读取心跳文件失败：" + truncate(err.Error(), 200)}
	}
	return parseHeartbeat(data, maxAge, now)
}

// parseHeartbeat 解析心跳内容并判断新鲜度（抽成纯函数方便单测）。
func parseHeartbeat(data []byte, maxAge time.Duration, now time.Time) ProbeResult {
	var hb heartbeatFile
	if err := json.Unmarshal(data, &hb); err != nil {
		return ProbeResult{Detail: "心跳 JSON 解析失败：" + truncate(err.Error(), 120)}
	}
	if !hb.OK {
		msg := hb.LastError
		if msg == "" {
			msg = "ok=false"
		}
		return ProbeResult{Detail: "组件自报异常：" + truncate(msg, 160)}
	}
	if hb.UpdatedAt == "" {
		return ProbeResult{Detail: "心跳缺少 updatedAt 字段"}
	}
	ts, err := time.Parse(time.RFC3339, hb.UpdatedAt)
	if err != nil {
		return ProbeResult{Detail: "心跳 updatedAt 格式错误：" + truncate(hb.UpdatedAt, 40)}
	}
	age := now.Sub(ts)
	if age < 0 {
		// 时钟回拨/时区误差：不把未来的时间当成过期。
		age = 0
	}
	if age > maxAge {
		return ProbeResult{Detail: fmt.Sprintf("心跳过期 %s（阈值 %s）", age.Round(time.Second), maxAge)}
	}
	return ProbeResult{OK: true}
}
