package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"time"
)

// 单次 HTTP 探测超时（规格：3s）。
const httpProbeTimeout = 3 * time.Second

// admin /readyz 仅展示查询的超时。
const displayProbeTimeout = 2 * time.Second

// readyResp 是 /readyz 的最小解析结构，用于识别 degraded。
type readyResp struct {
	Status string `json:"status"`
}

// probeClient 是探测共用的 HTTP 客户端：必须带超时，禁止使用 DefaultClient。
var probeClient = &http.Client{Timeout: httpProbeTimeout}

// probe 执行一次组件探测。dataDir 用于判断可选出口是否启用（未启用则健康空闲）。
func probe(ctx context.Context, spec componentSpec, healthDir, dataDir string, now time.Time) ProbeResult {
	// 可选出口未启用时（管理台关闭 / 分容器按需停容器）不探测心跳，视为健康空闲。
	if res, gated := egressGate(spec, dataDir); gated {
		return res
	}
	switch spec.Kind {
	case probeKindHTTP:
		res := probeHTTP(ctx, spec.URL)
		// admin 的 /readyz 只用于展示（规格：仅 liveness 参与判定，重启 admin 没有意义）。
		if res.OK && !res.Degraded && spec.DisplayURL != "" {
			if st := probeDisplayStatus(ctx, spec.DisplayURL); st != "" && st != "ok" {
				res.Detail = "readyz=" + st
			}
		}
		return res
	case probeKindHeartbeat:
		return readHeartbeat(filepath.Join(healthDir, spec.File), spec.MaxAge, now)
	default:
		return ProbeResult{Detail: "未知探测类型：" + spec.Kind}
	}
}

// probeHTTP 请求一个 liveness/readiness 地址：2xx 视为正常；
// body 里 status=degraded 记为降级（不重启）；其余状态码按失败处理。
func probeHTTP(ctx context.Context, url string) ProbeResult {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return ProbeResult{Detail: "构造探测请求失败：" + err.Error()}
	}
	resp, err := probeClient.Do(req)
	if err != nil {
		return ProbeResult{Detail: "请求失败：" + truncate(err.Error(), 200)}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		detail := strings.TrimSpace(string(body))
		if detail == "" {
			detail = http.StatusText(resp.StatusCode)
		}
		return ProbeResult{Detail: fmt.Sprintf("HTTP %d：%s", resp.StatusCode, truncate(detail, 200))}
	}
	// core/stun 的 /readyz 返回 JSON，status=degraded 只告警不重启。
	var rd readyResp
	if json.Unmarshal(body, &rd) == nil && rd.Status != "" && rd.Status != "ok" {
		return ProbeResult{OK: true, Degraded: true, Detail: "readyz=" + truncate(rd.Status, 40)}
	}
	return ProbeResult{OK: true}
}

// probeDisplayStatus 仅用于展示的 readyz 查询：失败/解析失败都返回空串，不影响判定。
func probeDisplayStatus(ctx context.Context, url string) string {
	dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), displayProbeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(dctx, http.MethodGet, url, nil)
	if err != nil {
		return ""
	}
	resp, err := probeClient.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
	var rd readyResp
	if json.Unmarshal(body, &rd) != nil {
		return ""
	}
	return rd.Status
}

// truncate 截断过长的文本，避免日志/事件文件被超长错误串撑大。
func truncate(s string, max int) string {
	s = strings.TrimSpace(s)
	if max <= 0 || len(s) <= max {
		return s
	}
	return s[:max] + "…"
}
