package main

import (
	"encoding/json"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestWriteJSONAtomic 验证原子写：内容可回读、可覆盖、无临时文件残留。
func TestWriteJSONAtomic(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "health", "selfheal.json")
	snap := Snapshot{
		Version:    Version,
		Mode:       "all",
		UpdatedAt:  "2026-12-05T23:30:00+08:00",
		Components: []ComponentStatus{},
		Events:     []Event{},
	}
	if err := writeJSONAtomic(path, snap); err != nil {
		t.Fatalf("原子写失败：%v", err)
	}
	var got Snapshot
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取原子写文件失败：%v", err)
	}
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("原子写文件不是合法 JSON：%v", err)
	}
	if got.Version != Version || got.Mode != "all" {
		t.Fatalf("回读内容不符：%+v", got)
	}

	// 覆盖写：更新 version 后再次写入应成功替换旧文件。
	snap.Version = "1.3.2-test"
	if err := writeJSONAtomic(path, snap); err != nil {
		t.Fatalf("覆盖原子写失败：%v", err)
	}
	data, _ = os.ReadFile(path)
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("覆盖后文件不是合法 JSON：%v", err)
	}
	if got.Version != "1.3.2-test" {
		t.Fatalf("覆盖写未生效，version=%q", got.Version)
	}

	// 不应残留临时文件。
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatalf("读取目录失败：%v", err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp") {
			t.Fatalf("原子写残留临时文件：%s", e.Name())
		}
	}
}

// newTestDaemon 构造一个数据目录指向临时目录的 daemon，避免测试写 /data。
func newTestDaemon(t *testing.T, mode string) *daemon {
	t.Helper()
	return newDaemon(daemonConfig{
		Mode:          mode,
		DataDir:       t.TempDir(),
		Enabled:       true,
		Grace:         startupGraceDefault,
		ProbeInterval: probeIntervalDefault,
		Logger:        log.New(io.Discard, "", 0),
	})
}

// TestDaemonSnapshot 验证快照包含版本、模式和全部受管组件。
func TestDaemonSnapshot(t *testing.T) {
	d := newTestDaemon(t, "all")
	snap := d.snapshot(time.Now())
	if snap.Version != Version {
		t.Fatalf("快照 version 应为 %q，实际 %q", Version, snap.Version)
	}
	if snap.Version != "1.3.2" {
		t.Fatalf("版本号必须为 1.3.1，实际 %q", snap.Version)
	}
	if snap.Mode != "all" {
		t.Fatalf("快照 mode 应为 all，实际 %q", snap.Mode)
	}
	names := make([]string, 0, len(snap.Components))
	for _, c := range snap.Components {
		names = append(names, c.Name)
	}
	if strings.Join(names, ",") != "core,stun,admin,plumb,proxy" {
		t.Fatalf("组件表不符，实际 %v", names)
	}
	if snap.Events == nil {
		t.Fatal("空事件应序列化为 []，不能是 nil")
	}
}

// TestDaemonSplitMode 验证 split 模式选择 docker 动作执行器且模式原样保留。
func TestDaemonSplitMode(t *testing.T) {
	d := newTestDaemon(t, "split")
	if d.mode != "split" {
		t.Fatalf("mode 应为 split，实际 %q", d.mode)
	}
	if _, ok := d.restarter.(*splitRestarter); !ok {
		t.Fatalf("split 模式应使用 splitRestarter，实际 %T", d.restarter)
	}
}

// TestDaemonUnknownModeFallsBackAll 验证未知模式回落 all，避免误用 docker。
func TestDaemonUnknownModeFallsBackAll(t *testing.T) {
	d := newTestDaemon(t, "weird-mode")
	if d.mode != "all" {
		t.Fatalf("未知模式应回落 all，实际 %q", d.mode)
	}
	if _, ok := d.restarter.(*allRestarter); !ok {
		t.Fatalf("回落 all 后应使用 allRestarter，实际 %T", d.restarter)
	}
}

// TestDaemonWriteSnapshot 验证 selfheal.json / events.json 落盘到 DATA_DIR/health。
func TestDaemonWriteSnapshot(t *testing.T) {
	d := newTestDaemon(t, "all")
	now := time.Now()
	d.persistEvents()
	d.writeSnapshot(now)

	for _, name := range []string{"events.json", "selfheal.json"} {
		path := filepath.Join(d.healthDir, name)
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("应写出 %s：%v", name, err)
		}
		if !json.Valid(data) {
			t.Fatalf("%s 不是合法 JSON：%s", name, string(data))
		}
	}

	data, _ := os.ReadFile(filepath.Join(d.healthDir, "selfheal.json"))
	var snap Snapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		t.Fatalf("selfheal.json 解析失败：%v", err)
	}
	if snap.Version != "1.3.2" || len(snap.Components) != 5 {
		t.Fatalf("selfheal.json 内容不符：version=%q components=%d", snap.Version, len(snap.Components))
	}
}

// TestComponentSpecsProbeTargets 验证各组件探测契约（地址、心跳阈值、重启目标）。
func TestComponentSpecsProbeTargets(t *testing.T) {
	specs := defaultComponentSpecs()
	byName := make(map[string]componentSpec, len(specs))
	for _, s := range specs {
		byName[s.Name] = s
	}
	cases := []struct {
		name      string
		url       string
		file      string
		maxAge    time.Duration
		require   string
		service   string
		container string
	}{
		{"core", "http://127.0.0.1:51821/readyz", "", 0, requireNone, "core", "homing-core"},
		{"stun", "http://127.0.0.1:51831/readyz", "", 0, requireNone, "stun", "homing-stun"},
		{"admin", "http://127.0.0.1:51822/healthz", "", 0, requireNone, "admin", "homing-admin"},
		{"plumb", "", "plumb.json", 45 * time.Second, requireEgress, "plumb", "homing-egress"},
		{"proxy", "", "proxy.json", 30 * time.Second, requireRemote, "proxy", "homing-proxy"},
	}
	for _, tc := range cases {
		s, ok := byName[tc.name]
		if !ok {
			t.Fatalf("缺少组件 %s", tc.name)
		}
		if s.URL != tc.url || s.File != tc.file || s.MaxAge != tc.maxAge ||
			s.Require != tc.require || s.Service != tc.service || s.Container != tc.container {
			t.Fatalf("组件 %s 契约不符：%+v", tc.name, s)
		}
	}
}
