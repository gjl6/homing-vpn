package main

// 发布协调器单测：指数退避状态机、发布时刻时间戳、原子写文件。

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPublishBackoffSequence(t *testing.T) {
	want := []time.Duration{
		2 * time.Second,
		4 * time.Second,
		8 * time.Second,
		16 * time.Second,
		32 * time.Second,
		64 * time.Second,
		128 * time.Second,
		256 * time.Second,
		300 * time.Second, // 封顶 5min
		300 * time.Second,
	}
	var b publishBackoffState
	for i, w := range want {
		if got := b.failed(); got != w {
			t.Fatalf("第 %d 次失败退避 = %v，期望 %v", i+1, got, w)
		}
	}
	// 成功后清零，下次失败重新从 2s 开始
	b.reset()
	if got := b.failed(); got != publishMinBackoff {
		t.Fatalf("reset 后首次退避 = %v，期望 %v", got, publishMinBackoff)
	}
}

func TestPublishBackoffMaxNeverExceeded(t *testing.T) {
	var b publishBackoffState
	for i := 0; i < 100; i++ {
		if d := b.failed(); d > publishMaxBackoff || d < publishMinBackoff {
			t.Fatalf("第 %d 次退避 %v 超出 [%v,%v]", i+1, d, publishMinBackoff, publishMaxBackoff)
		}
	}
}

func TestRecordValueUsesPublishTimestamp(t *testing.T) {
	ts := time.Unix(1700000000, 0)
	d := dnsConfig{ValueTpl: "v1;v4={{endpoint}};ts={{ts}}"}
	got := recordValue(d, "203.0.113.9:40000", ts)
	if !strings.Contains(got, "v4=203.0.113.9:40000") {
		t.Fatalf("记录内容缺少端点：%q", got)
	}
	if !strings.Contains(got, "ts=1700000000") {
		t.Fatalf("ts 未用发布时刻：%q", got)
	}
	// 默认模板也应有 v1 与端点
	if def := recordValue(dnsConfig{}, "1.2.3.4:5678", ts); !strings.Contains(def, "v1;v4=1.2.3.4:5678;ts=1700000000") {
		t.Fatalf("默认模板内容异常：%q", def)
	}
}

func TestRenderTplUsesPublishTimestamp(t *testing.T) {
	ts := time.Unix(1700000123, 0)
	d := dnsConfig{Record: "vpn.example.com", Domain: "example.com"}
	got := renderTpl("{{value}}@{{ts}}", d, "1.2.3.4:5678", "v1;v4=1.2.3.4:5678", ts)
	if got != "v1;v4=1.2.3.4:5678@1700000123" {
		t.Fatalf("renderTpl = %q", got)
	}
}

func TestWriteFileAtomic(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "endpoint.json")

	if err := writeFileAtomic(path, []byte(`{"v4":"1.2.3.4:1"}`), 0o644); err != nil {
		t.Fatalf("首次原子写失败：%v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取失败：%v", err)
	}
	if string(data) != `{"v4":"1.2.3.4:1"}` {
		t.Fatalf("内容不符：%q", data)
	}

	// 覆盖写：rename 后旧内容应被替换
	if err := writeFileAtomic(path, []byte(`{"v4":"5.6.7.8:2"}`), 0o644); err != nil {
		t.Fatalf("覆盖写失败：%v", err)
	}
	data, _ = os.ReadFile(path)
	if string(data) != `{"v4":"5.6.7.8:2"}` {
		t.Fatalf("覆盖后内容不符：%q", data)
	}

	// 不应残留临时文件
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("列目录失败：%v", err)
	}
	for _, e := range entries {
		if e.Name() != "endpoint.json" {
			t.Fatalf("残留临时文件：%s", e.Name())
		}
	}

	// 目标目录不存在时应自动创建
	nested := filepath.Join(dir, "sub", "dir", "endpoint.json")
	if err := writeFileAtomic(nested, []byte("ok"), 0o644); err != nil {
		t.Fatalf("自动建目录写失败：%v", err)
	}
	if data, err := os.ReadFile(nested); err != nil || string(data) != "ok" {
		t.Fatalf("嵌套路径写入失败：%q %v", data, err)
	}
}
