package main

import (
	"os"
	"path/filepath"
	"testing"
)

// TestReadEventsFile 验证 healthd 重启后能恢复 events.json 里的历史事件。
func TestReadEventsFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "events.json")
	events := []Event{
		{At: "2026-12-06T00:00:00+08:00", Component: "core", Action: "restart", Reason: "测试", OK: true},
		{At: "2026-12-06T00:01:00+08:00", Component: "admin", Action: "restart", Reason: "测试2", OK: false},
	}
	if err := writeJSONAtomic(path, eventsFile{Events: events}); err != nil {
		t.Fatalf("写事件文件失败：%v", err)
	}
	got := readEventsFile(path)
	if len(got) != 2 {
		t.Fatalf("恢复事件数量 = %d，期望 2", len(got))
	}
	if got[0].Component != "core" || got[1].Action != "restart" {
		t.Fatalf("恢复事件内容不符：%+v", got)
	}

	// 文件不存在或损坏时应安全返回空列表，不影响启动。
	if evs := readEventsFile(filepath.Join(dir, "missing.json")); evs != nil {
		t.Fatalf("缺失文件应返回 nil，得到 %v", evs)
	}
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte("{not-json"), 0o644); err != nil {
		t.Fatal(err)
	}
	if evs := readEventsFile(bad); evs != nil {
		t.Fatalf("损坏文件应返回 nil，得到 %v", evs)
	}
}
