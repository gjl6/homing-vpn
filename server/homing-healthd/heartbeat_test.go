package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var hbNow = time.Date(2026, 12, 5, 23, 30, 0, 0, time.FixedZone("CST", 8*3600))

func heartbeatJSON(updatedAt string, ok bool, lastErr string) []byte {
	return []byte(fmt.Sprintf(
		`{"component":"plumb","ok":%v,"enabled":true,"updatedAt":%q,"lastError":%q}`,
		ok, updatedAt, lastErr))
}

// TestParseHeartbeatFresh 验证新鲜心跳判定为正常。
func TestParseHeartbeatFresh(t *testing.T) {
	updated := hbNow.Add(-10 * time.Second).Format(time.RFC3339)
	res := parseHeartbeat(heartbeatJSON(updated, true, ""), 45*time.Second, hbNow)
	if !res.OK || res.Degraded {
		t.Fatalf("10s 前的心跳应判正常，实际 %+v", res)
	}
}

// TestParseHeartbeatStale 验证超过阈值的心跳判定为 stale。
func TestParseHeartbeatStale(t *testing.T) {
	for _, tc := range []struct {
		name string
		age  time.Duration
		want bool // 是否仍算正常
	}{
		{"阈值内 44s", 44 * time.Second, true},
		{"刚好阈值 45s", 45 * time.Second, true},
		{"超过阈值 46s", 46 * time.Second, false},
		{"明显过期 5min", 5 * time.Minute, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			updated := hbNow.Add(-tc.age).Format(time.RFC3339)
			res := parseHeartbeat(heartbeatJSON(updated, true, ""), 45*time.Second, hbNow)
			if res.OK != tc.want {
				t.Fatalf("age=%s 期望 OK=%v，实际 %+v", tc.age, tc.want, res)
			}
			if !tc.want && !strings.Contains(res.Detail, "过期") {
				t.Fatalf("stale 心跳 detail 应说明过期，实际 %q", res.Detail)
			}
		})
	}
}

// TestParseHeartbeatNotOK 验证组件自报 ok=false 但心跳新鲜时只算 degraded，不触发重启。
func TestParseHeartbeatNotOK(t *testing.T) {
	updated := hbNow.Format(time.RFC3339)
	res := parseHeartbeat(heartbeatJSON(updated, false, "tun 未就绪"), 45*time.Second, hbNow)
	if !res.OK || !res.Degraded {
		t.Fatalf("新鲜的 ok=false 应判 degraded（OK=true），实际 %+v", res)
	}
	if !strings.Contains(res.Detail, "tun 未就绪") {
		t.Fatalf("detail 应包含 lastError，实际 %q", res.Detail)
	}
}

// TestParseHeartbeatStaleNotOK 验证 ok=false 且心跳过期仍然判失败（runner 可能已挂）。
func TestParseHeartbeatStaleNotOK(t *testing.T) {
	updated := hbNow.Add(-10 * time.Minute).Format(time.RFC3339)
	res := parseHeartbeat(heartbeatJSON(updated, false, "tun 未就绪"), 45*time.Second, hbNow)
	if res.OK {
		t.Fatalf("过期心跳应判失败，实际 %+v", res)
	}
	if !strings.Contains(res.Detail, "过期") {
		t.Fatalf("detail 应说明过期，实际 %q", res.Detail)
	}
}

// TestParseHeartbeatFuture 验证未来时间（时钟误差）不会被误判为过期。
func TestParseHeartbeatFuture(t *testing.T) {
	updated := hbNow.Add(2 * time.Second).Format(time.RFC3339)
	res := parseHeartbeat(heartbeatJSON(updated, true, ""), 45*time.Second, hbNow)
	if !res.OK {
		t.Fatalf("未来时间的心跳不应判过期，实际 %+v", res)
	}
}

// TestParseHeartbeatMalformed 验证各种格式错误的 JSON 均判失败且不 panic。
func TestParseHeartbeatMalformed(t *testing.T) {
	cases := map[string]string{
		"非法 JSON":      `{not json`,
		"缺少 updatedAt": `{"component":"plumb","ok":true}`,
		"时间格式错误":       `{"component":"plumb","ok":true,"updatedAt":"昨天"}`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			res := parseHeartbeat([]byte(body), 45*time.Second, hbNow)
			if res.OK {
				t.Fatalf("非法心跳应判失败，实际 %+v", res)
			}
		})
	}
}

// TestReadHeartbeatFile 验证文件读取路径（存在/不存在）。
func TestReadHeartbeatFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "plumb.json")

	res := readHeartbeat(path, 45*time.Second, hbNow)
	if res.OK {
		t.Fatal("心跳文件不存在时应判失败")
	}
	if !strings.Contains(res.Detail, "不存在") {
		t.Fatalf("detail 应说明文件不存在，实际 %q", res.Detail)
	}

	updated := hbNow.Add(-5 * time.Second).Format(time.RFC3339)
	if err := os.WriteFile(path, heartbeatJSON(updated, true, ""), 0o644); err != nil {
		t.Fatalf("写测试心跳文件失败：%v", err)
	}
	res = readHeartbeat(path, 45*time.Second, hbNow)
	if !res.OK {
		t.Fatalf("新鲜心跳文件应判正常，实际 %+v", res)
	}
}
