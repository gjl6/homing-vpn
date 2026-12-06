package main

// /readyz 与 /api/status 的健康状态输出。
//
// /readyz 契约（1.3.1）：
//
//	{"status":"ok|failed","component":"core","version":"1.3.1","checks":{
//	   "iface":{"ok":true,"detail":""},"wg":{"ok":true},"addrs":{"ok":true},
//	   "nat":{"ok":true},"forwarding":{"ok":true},"probe":{"ok":true}},
//	 "lastReconcile":"...","reconcileErrors":0,"probePort":51824}
//
// 所有检查都读 reconcile/探针的缓存结果，HTTP handler 里不 fork ip/iptables。
// critical 项任一为 false → status=failed 且 HTTP 503；全部通过 → 200。

import (
	"net/http"
	"time"
)

// readyzCheck 普通检查项；detail 为空时省略。
type readyzCheck struct {
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

// readyzIfaceCheck iface 检查按契约始终输出 detail 字段（空字符串表示正常）。
type readyzIfaceCheck struct {
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

type readyzChecks struct {
	Iface      readyzIfaceCheck `json:"iface"`
	WG         readyzCheck      `json:"wg"`
	Addrs      readyzCheck      `json:"addrs"`
	NAT        readyzCheck      `json:"nat"`
	Forwarding readyzCheck      `json:"forwarding"`
	Probe      readyzCheck      `json:"probe"`
}

type readyzResponse struct {
	Status          string       `json:"status"`
	Component       string       `json:"component"`
	Version         string       `json:"version"`
	Checks          readyzChecks `json:"checks"`
	LastReconcile   string       `json:"lastReconcile"`
	ReconcileErrors int64        `json:"reconcileErrors"`
	ProbePort       int          `json:"probePort"`
}

func formatTimeIfSet(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Format(time.RFC3339)
}

// buildReadyz 汇总 reconcile 缓存与探针状态，返回响应体与是否 ready。
func buildReadyz() (readyzResponse, bool) {
	rs := recState.snapshot()
	probeOK, probeDetail := probeCheck()
	resp := readyzResponse{
		Status:          "ok",
		Component:       "core",
		Version:         Version,
		LastReconcile:   formatTimeIfSet(rs.LastAt),
		ReconcileErrors: rs.ErrorCount,
		ProbePort:       *probePort,
		Checks: readyzChecks{
			Iface:      readyzIfaceCheck{OK: rs.Iface.OK, Detail: rs.Iface.Detail},
			WG:         readyzCheck{OK: rs.WG.OK, Detail: rs.WG.Detail},
			Addrs:      readyzCheck{OK: rs.Addrs.OK, Detail: rs.Addrs.Detail},
			NAT:        readyzCheck{OK: rs.NAT.OK, Detail: rs.NAT.Detail},
			Forwarding: readyzCheck{OK: rs.Forwarding.OK, Detail: rs.Forwarding.Detail},
			Probe:      readyzCheck{OK: probeOK, Detail: probeDetail},
		},
	}
	ready := rs.Iface.OK && rs.WG.OK && rs.Addrs.OK && rs.NAT.OK && rs.Forwarding.OK && probeOK
	if !ready {
		resp.Status = "failed"
	}
	return resp, ready
}

// handleReadyz 实现 GET /readyz：ok→200，failed→503。
func handleReadyz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	resp, ready := buildReadyz()
	code := http.StatusOK
	if !ready {
		code = http.StatusServiceUnavailable
	}
	writeJSON(w, code, resp)
}

// handleStatus 实现 GET /api/status：保留原有字段，新增 version/ready/lastReconcile/
// reconcileErrors/probe 等信息（只加字段，不破坏旧调用方）。
func handleStatus(w http.ResponseWriter, r *http.Request) {
	rs := recState.snapshot()
	probe := probeEcho.snapshot()
	statMu.Lock()
	peerCount := len(stats)
	statsAt := statsUpdatedAt
	statsError := statsErr
	statMu.Unlock()
	snap := snapshotData()
	resp, ready := buildReadyz()
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"iface": *iface, "listenPort": snap.ListenPort, "clients": len(snap.Clients),
		"peersWithStats": peerCount, "uptimeSeconds": int64(time.Since(startedAt).Seconds()),

		"version":         Version,
		"ready":           ready,
		"status":          resp.Status,
		"lastReconcile":   resp.LastReconcile,
		"reconcileErrors": rs.ErrorCount,
		"statsUpdatedAt":  formatTimeIfSet(statsAt),
		"statsError":      statsError,
		"probe": map[string]interface{}{
			"port":      *probePort,
			"bound":     probe.Bound,
			"addr":      probe.Addr,
			"packets":   probe.Packets,
			"lastReply": formatTimeIfSet(probe.LastReply),
			"rebuilds":  probe.Rebuilds,
		},
	})
}
