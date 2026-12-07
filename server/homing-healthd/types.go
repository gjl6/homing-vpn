// Package main 实现 Homing 的功能级自愈守护进程 homing-healthd。
//
// 设计分层（见自愈规格第 3 节）：
//   - L2：各组件自己上报功能健康（HTTP 组件的 /readyz、无 HTTP 组件的心跳文件）；
//   - L3：healthd 只做「探测 + 持续失败才重启」，进程内 reconcile 由各组件自己负责；
//   - 动作之间带退避，连续失败升级为 failed 后降频，避免放大故障。
//
// 输出文件（统一放 /data/health/，原子写）：
//   - events.json   自愈动作事件，保留最近 200 条；
//   - selfheal.json 每 10s 的状态快照，供 admin 读取展示。
//
// HTTP 接口（默认 127.0.0.1:51825）：
//   - GET /healthz 存活探针，固定 200 "ok";
//   - GET /status  与 selfheal.json 同构的实时状态。
package main

import "time"

// Version 与其它 Homing 组件保持一致的版本号。
const Version = "1.3.2"

// 组件状态三档：ok 正常 / degraded 可告警但不重启 / failed 触发重启。
const (
	StatusOK       = "ok"
	StatusDegraded = "degraded"
	StatusFailed   = "failed"
)

// 探测方式。
const (
	probeKindHTTP      = "http"      // 请求 /readyz 或 /healthz
	probeKindHeartbeat = "heartbeat" // 读取 /data/health/*.json 心跳
)

// 组件启用条件：可选出口由管理台按需启停，未启用时该组件不参与自愈探测。
// 否则分容器模式下“按需停掉出口容器”会被误判为故障并反复拉起。
const (
	requireNone   = ""              // 总是探测
	requireEgress = "egress"        // 出口总开关启用（plumb）
	requireRemote = "egress-remote" // 出口启用且为 remote 模式（homing-proxy）
)

// ProbeResult 是一次功能探测的结果。
type ProbeResult struct {
	OK       bool   // 功能是否正常；false 计入连续失败
	Degraded bool   // 功能降级：不触发重启，只在状态中展示 degraded
	Detail   string // 失败原因或 readyz 摘要
}

// componentSpec 描述一个受管组件：如何探测、如何重启。
type componentSpec struct {
	Name       string        // 组件名（事件与快照中使用）
	Kind       string        // probeKindHTTP / probeKindHeartbeat
	URL        string        // Kind=probeKindHTTP 时的探测地址
	DisplayURL string        // 仅用于展示的补充地址（admin 的 /readyz 不参与判定）
	File       string        // Kind=probeKindHeartbeat 时的心跳文件名（相对 healthDir）
	MaxAge     time.Duration // 心跳最大允许年龄
	Require    string        // 启用条件：requireNone/requireEgress/requireRemote
	Service    string        // all 模式下 runit 服务名
	Container  string        // split 模式下容器名
}

// ComponentStatus 是快照/接口里单个组件的状态。
type ComponentStatus struct {
	Name            string `json:"name"`
	Status          string `json:"status"`
	Detail          string `json:"detail"`
	LastProbe       string `json:"lastProbe"`
	LastOk          string `json:"lastOk"`
	Failures        int    `json:"failures"`
	Restarts        int    `json:"restarts"`
	NextActionAfter string `json:"nextActionAfter"`
}

// Event 是一次自愈动作事件。
type Event struct {
	At         string `json:"at"`
	Component  string `json:"component"`
	Action     string `json:"action"`
	Reason     string `json:"reason"`
	OK         bool   `json:"ok"`
	DurationMs int64  `json:"durationMs"`
	DryRun     bool   `json:"dryRun,omitempty"`
	Detail     string `json:"detail,omitempty"`
}

// eventsFile 是 /data/health/events.json 的结构。
type eventsFile struct {
	Events []Event `json:"events"`
}

// Snapshot 是 /data/health/selfheal.json 与 GET /status 的数据结构。
type Snapshot struct {
	Version    string            `json:"version"`
	Mode       string            `json:"mode"`
	UpdatedAt  string            `json:"updatedAt"`
	Components []ComponentStatus `json:"components"`
	Events     []Event           `json:"events"`
}

// formatTime 把时间格式化为 RFC3339（本地时区，容器内 TZ=Asia/Shanghai）；零值返回空串。
func formatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Format(time.RFC3339)
}
