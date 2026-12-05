package main

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// writeTempJSON 写一个临时 JSON 文件供心跳/新鲜度测试使用。
func writeTempJSON(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := writeFileAtomic(p, []byte(body), 0o600); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
	return p
}

// TestWriteFileAtomic 校验原子写：内容、覆盖、目录自动创建、不留临时文件。
func TestWriteFileAtomic(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "nested", "config.json")
	if err := writeFileAtomic(p, []byte(`{"a":1}`), 0o600); err != nil {
		t.Fatalf("首次原子写失败: %v", err)
	}
	b, err := os.ReadFile(p)
	if err != nil || string(b) != `{"a":1}` {
		t.Fatalf("读取内容不一致: %q err=%v", string(b), err)
	}
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(p); err == nil && fi.Mode().Perm() != 0o600 {
			t.Fatalf("权限应为 0600，实际 %v", fi.Mode().Perm())
		}
	}
	if err := writeFileAtomic(p, []byte(`{"a":2,"b":"x"}`), 0o600); err != nil {
		t.Fatalf("覆盖原子写失败: %v", err)
	}
	b, _ = os.ReadFile(p)
	if string(b) != `{"a":2,"b":"x"}` {
		t.Fatalf("覆盖后内容不一致: %q", string(b))
	}
	entries, err := os.ReadDir(filepath.Dir(p))
	if err != nil {
		t.Fatalf("读取目录失败: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "config.json" {
		t.Fatalf("原子写不应留下临时文件，目录内容: %v", entries)
	}
}

// TestHeartbeatFreshness 校验心跳新鲜度判定（内容时间优先、过期/缺失判定）。
func TestHeartbeatFreshness(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	freshPath := writeTempJSON(t, dir, "fresh.json",
		`{"ok":true,"updatedAt":"`+now.Add(-5*time.Second).Format(time.RFC3339)+`"}`)
	hb := readHeartbeatFile(freshPath, 20*time.Second, now)
	if !hb.Exists || !hb.Fresh || !hb.OK {
		t.Fatalf("5 秒前的心跳应判为新鲜: %+v", hb)
	}
	if hb.AgeSeconds < 3 || hb.AgeSeconds > 8 {
		t.Fatalf("心跳年龄计算异常: %d", hb.AgeSeconds)
	}

	stalePath := writeTempJSON(t, dir, "stale.json",
		`{"ok":true,"updatedAt":"`+now.Add(-3*time.Minute).Format(time.RFC3339)+`"}`)
	if hb := readHeartbeatFile(stalePath, 20*time.Second, now); hb.Fresh {
		t.Fatalf("3 分钟前的心跳不应判为新鲜: %+v", hb)
	}

	// egress-status.json 用 heartbeatAt 字段（plumber 每轮刷新）；缺失时退回文件 mtime。
	egPath := writeTempJSON(t, dir, "egress-status.json",
		`{"applied":true,"heartbeatAt":"`+now.Add(-8*time.Second).Format(time.RFC3339)+`"}`)
	age, ok := fileHeartbeatAge(egPath, "heartbeatAt")
	if !ok || !freshWithin(age, heartbeatFreshPlumb) {
		t.Fatalf("heartbeatAt 新鲜度判定失败: age=%d ok=%v", age, ok)
	}
	oldPath := writeTempJSON(t, dir, "old-status.json",
		`{"applied":true,"updatedAt":"`+now.Add(-time.Hour).Format(time.RFC3339)+`"}`)
	if age, ok := fileHeartbeatAge(oldPath, "heartbeatAt"); !ok || !freshWithin(age, heartbeatFreshPlumb) {
		t.Fatalf("缺少 heartbeatAt 时应退回文件 mtime（刚写的新鲜），age=%d ok=%v", age, ok)
	}

	missing := filepath.Join(dir, "not-exists.json")
	if _, ok := fileHeartbeatAge(missing, "heartbeatAt"); ok {
		t.Fatal("不存在的文件不应返回有效时间")
	}
	if hb := readHeartbeatFile(missing, time.Second, now); hb.Exists || hb.Fresh {
		t.Fatalf("缺失心跳文件判定异常: %+v", hb)
	}
}

// TestHeartbeatContainerState 校验单容器模式 running/unknown/exited 判定。
func TestHeartbeatContainerState(t *testing.T) {
	ttl := 20 * time.Second
	cases := []struct {
		name string
		hb   heartbeatInfo
		want string
	}{
		{"新鲜心跳", heartbeatInfo{Exists: true, Fresh: true}, "running"},
		{"短暂过期", heartbeatInfo{Exists: true, AgeSeconds: 30}, "unknown"},
		{"长时间过期", heartbeatInfo{Exists: true, AgeSeconds: 120}, "exited"},
		{"缺失", heartbeatInfo{}, "unknown"},
	}
	for _, c := range cases {
		if got := heartbeatContainerState(c.hb, ttl); got != c.want {
			t.Fatalf("%s: 期望 %s，实际 %s", c.name, c.want, got)
		}
	}
}

// TestMergeStunConfigPreservesTarget 校验 STUN 配置合并：只覆盖表单字段，
// target 与未知字段必须原样保留（否则端口对账会被 UI 保存冲掉）。
func TestMergeStunConfigPreservesTarget(t *testing.T) {
	old := map[string]interface{}{
		"target":      "127.0.0.1:51820",
		"stunServers": []interface{}{"old.example:3478"},
		"dns":         map[string]interface{}{"enabled": true},
		"unknownKey":  "keep-me",
	}
	patch := map[string]interface{}{
		"stunServers": []interface{}{"stun.example:3478"},
		"notifyURL":   "https://ntfy.example/topic",
		"target":      "127.0.0.1:19999", // 表单不应能改 target
		"hacked":      "should-not-appear",
	}
	got := mergeStunConfig(old, patch)
	if got["target"] != "127.0.0.1:51820" {
		t.Fatalf("target 应保留旧值，实际 %v", got["target"])
	}
	if got["unknownKey"] != "keep-me" {
		t.Fatalf("未知字段应保留，实际 %v", got["unknownKey"])
	}
	if got["notifyURL"] != "https://ntfy.example/topic" {
		t.Fatalf("notifyURL 应被覆盖，实际 %v", got["notifyURL"])
	}
	if _, has := got["hacked"]; has {
		t.Fatal("表单未声明字段不应写入 STUN 配置")
	}
	// 只改 target：其它字段不变，且内容确实变化才算 changed。
	next, want, changed := mergeStunTarget(old, 51830)
	if !changed || want != "127.0.0.1:51830" || next["target"] != want {
		t.Fatalf("mergeStunTarget 异常: changed=%v want=%s next=%v", changed, want, next["target"])
	}
	if next["unknownKey"] != "keep-me" {
		t.Fatal("mergeStunTarget 不应丢未知字段")
	}
	_, _, changed = mergeStunTarget(next, 51830)
	if changed {
		t.Fatal("target 未变化时不应触发写入")
	}
}

// TestSyncStunTarget 校验 target 对账落盘：文件不存在时创建、已有文件保留未知字段。
func TestSyncStunTarget(t *testing.T) {
	dir := t.TempDir()
	oldPath := stunCfgPath
	stunCfgPath = filepath.Join(dir, "stun", "config.json")
	defer func() { stunCfgPath = oldPath }()

	changed, err := syncStunTarget(51830)
	if err != nil || !changed {
		t.Fatalf("文件不存在时应创建 target: changed=%v err=%v", changed, err)
	}
	cfg, err := readStunConfigMap()
	if err != nil || cfg["target"] != "127.0.0.1:51830" {
		t.Fatalf("创建后的 target 不对: %v err=%v", cfg["target"], err)
	}

	cfg["dns"] = map[string]interface{}{"enabled": true}
	cfg["unknownField"] = "keep"
	if err := writeStunConfigMap(cfg); err != nil {
		t.Fatalf("写 STUN 配置失败: %v", err)
	}
	changed, err = syncStunTarget(51831)
	if err != nil || !changed {
		t.Fatalf("端口变化时应改写 target: changed=%v err=%v", changed, err)
	}
	cfg, _ = readStunConfigMap()
	if cfg["target"] != "127.0.0.1:51831" || cfg["unknownField"] != "keep" {
		t.Fatalf("同步 target 时丢了其它字段: %v", cfg)
	}
	changed, err = syncStunTarget(51831)
	if err != nil || changed {
		t.Fatalf("target 已一致时不应重复写: changed=%v err=%v", changed, err)
	}
}

// TestStunPunchedEndpointFreshness 校验打洞端点只接受 lastStunOk 120s 内的结果。
func TestStunPunchedEndpointFreshness(t *testing.T) {
	now := time.Now()
	st := map[string]interface{}{
		"lastStunOk": now.Add(-30 * time.Second).Format(time.RFC3339),
		"current":    map[string]interface{}{"address": "203.0.113.10:51820"},
		"v6Endpoint": "[2001:db8::1]:51820",
	}
	eps := stunPunchedEndpoints(st, now)
	if len(eps) != 2 {
		t.Fatalf("新鲜打洞端点应有 2 个，实际 %v", eps)
	}
	st["lastStunOk"] = now.Add(-5 * time.Minute).Format(time.RFC3339)
	if eps := stunPunchedEndpoints(st, now); len(eps) != 0 {
		t.Fatalf("过期的打洞端点不应加入候选，实际 %v", eps)
	}
	delete(st, "lastStunOk")
	if eps := stunPunchedEndpoints(st, now); len(eps) != 0 {
		t.Fatalf("没有 lastStunOk 时不应加入候选，实际 %v", eps)
	}

	// stunHealth：新鲜端点 healthy=true，过期 healthy=false。
	st["lastStunOk"] = now.Add(-10 * time.Second).Format(time.RFC3339)
	st["current"] = map[string]interface{}{
		"address":    "203.0.113.10:51820",
		"updated_at": now.Add(-20 * time.Second).Format(time.RFC3339),
	}
	health := stunHealthInfo(st, nil, now)
	if health["healthy"] != true {
		t.Fatalf("新鲜端点应 healthy=true: %v", health)
	}
	if health["endpointAgeSeconds"] != 20 {
		t.Fatalf("端点年龄计算异常: %v", health["endpointAgeSeconds"])
	}
	st["lastStunOk"] = now.Add(-10 * time.Minute).Format(time.RFC3339)
	health = stunHealthInfo(st, nil, now)
	if health["healthy"] != false {
		t.Fatalf("过期端点应 healthy=false: %v", health)
	}
	health = stunHealthInfo(nil, errors.New("connection refused"), now)
	if health["healthy"] != false || health["error"] == "" {
		t.Fatalf("STUN 不可达时应带 error: %v", health)
	}
}

// TestCorePortFallback 校验 corePort 优先级：自愈缓存（30s）→ stun target → 51820。
func TestCorePortFallback(t *testing.T) {
	dir := t.TempDir()
	oldPath := stunCfgPath
	stunCfgPath = filepath.Join(dir, "stun", "config.json")
	resetCache := func() {
		corePortMu.Lock()
		corePortCached = 0
		corePortCacheAt = time.Time{}
		corePortMu.Unlock()
	}
	resetCache()
	defer func() {
		stunCfgPath = oldPath
		resetCache()
	}()

	if got := corePort(); got != 51820 {
		t.Fatalf("没有配置时应回退 51820，实际 %d", got)
	}
	if err := writeFileAtomic(stunCfgPath, []byte(`{"target":"127.0.0.1:51999"}`), 0o600); err != nil {
		t.Fatalf("写 STUN 配置失败: %v", err)
	}
	if got := corePort(); got != 51999 {
		t.Fatalf("应回退读取 stun target 51999，实际 %d", got)
	}
	setCorePortCache(51833)
	if got := corePort(); got != 51833 {
		t.Fatalf("应优先使用自愈循环缓存 51833，实际 %d", got)
	}
	corePortMu.Lock()
	corePortCacheAt = time.Now().Add(-corePortCacheTTL - time.Second)
	corePortMu.Unlock()
	if got := corePort(); got != 51999 {
		t.Fatalf("缓存过期后应回退 stun target 51999，实际 %d", got)
	}
	if err := writeFileAtomic(stunCfgPath, []byte(`not-json`), 0o600); err != nil {
		t.Fatalf("写坏配置失败: %v", err)
	}
	if got := corePort(); got != 51820 {
		t.Fatalf("配置损坏时应回退 51820，实际 %d", got)
	}
}

// TestFileSnapshotRestore 校验配置事务快照回滚：原来存在的恢复、原来不存在的删除。
func TestFileSnapshotRestore(t *testing.T) {
	dir := t.TempDir()
	existing := filepath.Join(dir, "egress.json")
	created := filepath.Join(dir, "proxy.yaml")
	if err := writeFileAtomic(existing, []byte("old-config"), 0o600); err != nil {
		t.Fatalf("准备旧文件失败: %v", err)
	}
	snaps := snapshotFiles(existing, created)
	if err := writeFileAtomic(existing, []byte("new-config"), 0o600); err != nil {
		t.Fatalf("写新配置失败: %v", err)
	}
	if err := writeFileAtomic(created, []byte("new-file"), 0o600); err != nil {
		t.Fatalf("写新文件失败: %v", err)
	}
	if err := restoreFileSnapshots(snaps); err != nil {
		t.Fatalf("回滚失败: %v", err)
	}
	if b, _ := os.ReadFile(existing); string(b) != "old-config" {
		t.Fatalf("旧文件未恢复: %q", string(b))
	}
	if _, err := os.Stat(created); !os.IsNotExist(err) {
		t.Fatalf("原来不存在的文件应被删除，err=%v", err)
	}
}

// TestClassifyDockerErr 校验 docker 不可用与容器不存在的区分。
func TestClassifyDockerErr(t *testing.T) {
	if got := classifyDockerErr([]byte("Error: No such object: homing-egress"), errors.New("exit status 1")); got != "missing" {
		t.Fatalf("容器不存在应返回 missing，实际 %s", got)
	}
	if got := classifyDockerErr(nil, errors.New("Cannot connect to the Docker daemon at unix:///var/run/docker.sock")); got != "docker-unavailable" {
		t.Fatalf("docker 守护进程不可用应返回 docker-unavailable，实际 %s", got)
	}
}
