package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// resetSelfhealTestState 清理自愈相关的全局状态，保证集成测试互不影响。
func resetSelfhealTestState() {
	sh.mu.Lock()
	sh.lastRun = time.Time{}
	sh.runs = 0
	sh.lastError = ""
	sh.coreReady = readyCheckSnapshot{}
	sh.stunReady = readyCheckSnapshot{}
	sh.announce = announceSnapshot{}
	sh.plumb = heartbeatInfo{}
	sh.proxy = heartbeatInfo{}
	sh.upstream = proxyUpstreamStatus{}
	sh.upstreamAt = time.Time{}
	sh.mu.Unlock()
	corePortMu.Lock()
	corePortCached = 0
	corePortCacheAt = time.Time{}
	corePortMu.Unlock()
	adminEventsMu.Lock()
	adminEvents = nil
	adminEventsMu.Unlock()
	wgMu.Lock()
	coreCookie = ""
	wgMu.Unlock()
}

// TestSelfhealTickEndToEnd 用 mock core/stun 跑一轮真实对账：
// core 端口缓存、stun target 合并写、公告板端点不一致触发 /reconcile、事件落盘。
func TestSelfhealTickEndToEnd(t *testing.T) {
	dir := t.TempDir()
	oldCoreBase, oldStunBase := coreBase, stunBase
	oldStunCfg, oldEndpoint := stunCfgPath, endpointPath
	oldEvents, oldEgressCfg := adminEventsPath, egressCfgPath
	oldPlumb, oldProxy := plumbHealthPath, proxyHealthPath
	defer func() {
		coreBase, stunBase = oldCoreBase, oldStunBase
		stunCfgPath, endpointPath = oldStunCfg, oldEndpoint
		adminEventsPath, egressCfgPath = oldEvents, oldEgressCfg
		plumbHealthPath, proxyHealthPath = oldPlumb, oldProxy
		resetSelfhealTestState()
	}()
	resetSelfhealTestState()

	stunCfgPath = dir + "/stun/config.json"
	endpointPath = dir + "/stun/endpoint.json"
	adminEventsPath = dir + "/health/admin-events.json"
	egressCfgPath = dir + "/egress.json"
	plumbHealthPath = dir + "/health/plumb.json"
	proxyHealthPath = dir + "/health/proxy.json"
	if err := os.MkdirAll(dir+"/stun", 0o755); err != nil {
		t.Fatalf("创建测试目录失败: %v", err)
	}
	if err := os.MkdirAll(dir+"/health", 0o755); err != nil {
		t.Fatalf("创建测试目录失败: %v", err)
	}

	var reconcileHits int32
	coreSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/auth/password":
			http.SetCookie(w, &http.Cookie{Name: "homing", Value: "test"})
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/api/admin/interface":
			if r.Header.Get("Cookie") == "" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"listenPort":51830,"port":51830,"addresses":["10.8.0.1/24"]}`))
		case "/readyz":
			_, _ = w.Write([]byte(`{"status":"ok","component":"core","checks":{"iface":{"ok":true}}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer coreSrv.Close()
	coreBase = coreSrv.URL

	stunSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/status":
			now := time.Now().Format(time.RFC3339)
			_, _ = w.Write([]byte(`{"dnsEnabled":true,"lastDnsOk":"` + now + `","lastDnsErr":"",` +
				`"lastStunOk":"` + now + `","listen":"0.0.0.0:37122",` +
				`"current":{"ip":"203.0.113.9","port":51830,"address":"203.0.113.9:51830","updated_at":"` + now + `"}}`))
		case "/readyz":
			_, _ = w.Write([]byte(`{"status":"ok","component":"stun","checks":{"socket":{"ok":true},"endpoint":{"ok":true}}}`))
		case "/reconcile":
			atomic.AddInt32(&reconcileHits, 1)
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer stunSrv.Close()
	stunBase = stunSrv.URL

	// 旧的 stun 配置（含未知字段），endpoint 文件与 STUN 当前端点不一致。
	if err := writeStunConfigMap(map[string]interface{}{
		"target": "127.0.0.1:1",
		"keep":   "keep-me",
		"dns":    map[string]interface{}{"enabled": true},
	}); err != nil {
		t.Fatalf("写入旧 stun 配置失败: %v", err)
	}
	if err := writeFileAtomic(endpointPath, []byte(`{"type":"endpoint","v4":"203.0.113.1:51830"}`), 0o600); err != nil {
		t.Fatalf("写入 endpoint 文件失败: %v", err)
	}

	selfhealTick()

	// 1) core 端口缓存生效
	if got := corePort(); got != 51830 {
		t.Fatalf("corePort 应使用自愈缓存 51830，实际 %d", got)
	}
	// 2) stun target 合并写：只改 target，保留未知字段
	cfg, err := readStunConfigMap()
	if err != nil {
		t.Fatalf("读取 stun 配置失败: %v", err)
	}
	if cfg["target"] != "127.0.0.1:51830" {
		t.Fatalf("stun target 未对齐: %v", cfg["target"])
	}
	if cfg["keep"] != "keep-me" {
		t.Fatalf("stun 配置未知字段丢失: %v", cfg)
	}
	// 3) 端点文件与当前端点不一致 → 触发 reconcile
	if n := atomic.LoadInt32(&reconcileHits); n != 1 {
		t.Fatalf("端点不一致应触发 1 次 /reconcile，实际 %d", n)
	}
	// 4) readyz 探测结果已缓存
	snap := sh.snapshot()
	if !snap.CoreReady.OK || !snap.StunReady.OK || snap.LastRun.IsZero() {
		t.Fatalf("自愈循环状态未更新: %+v", snap)
	}
	// 5) 自愈事件已原子落盘
	b, err := os.ReadFile(adminEventsPath)
	if err != nil {
		t.Fatalf("读取 admin-events.json 失败: %v", err)
	}
	if !strings.Contains(string(b), "reconcile") || !strings.Contains(string(b), "不一致") {
		t.Fatalf("admin-events.json 缺少 reconcile 事件: %s", string(b))
	}
}
