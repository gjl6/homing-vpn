package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestProbeHTTPStatus 验证 HTTP 探测对 200/503/纯文本/JSON 的处理。
func TestProbeHTTPStatus(t *testing.T) {
	cases := []struct {
		name         string
		status       int
		body         string
		wantOK       bool
		wantDegraded bool
		wantDetail   string
	}{
		{
			name:   "readyz ok",
			status: http.StatusOK,
			body:   `{"status":"ok","component":"core"}`,
			wantOK: true,
		},
		{
			name:         "readyz degraded 只告警",
			status:       http.StatusOK,
			body:         `{"status":"degraded","component":"stun"}`,
			wantOK:       true,
			wantDegraded: true,
			wantDetail:   "readyz=degraded",
		},
		{
			name:       "liveness 纯文本 ok",
			status:     http.StatusOK,
			body:       "ok",
			wantOK:     true,
			wantDetail: "",
		},
		{
			name:       "readyz failed 503",
			status:     http.StatusServiceUnavailable,
			body:       `{"status":"failed"}`,
			wantOK:     false,
			wantDetail: "HTTP 503",
		},
		{
			name:       "404 也按失败处理",
			status:     http.StatusNotFound,
			body:       "not found",
			wantOK:     false,
			wantDetail: "HTTP 404",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			res := probeHTTP(context.Background(), srv.URL)
			if res.OK != tc.wantOK || res.Degraded != tc.wantDegraded {
				t.Fatalf("探测结果不符，want OK=%v Degraded=%v，实际 %+v", tc.wantOK, tc.wantDegraded, res)
			}
			if tc.wantDetail != "" && !strings.Contains(res.Detail, tc.wantDetail) {
				t.Fatalf("detail 应包含 %q，实际 %q", tc.wantDetail, res.Detail)
			}
		})
	}
}

// TestProbeHTTPConnectionRefused 验证连接失败（服务未启动）判失败且不 panic。
func TestProbeHTTPConnectionRefused(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	url := srv.URL
	srv.Close() // 立即关闭，模拟端口无人监听
	res := probeHTTP(context.Background(), url)
	if res.OK {
		t.Fatalf("连接失败应判失败，实际 %+v", res)
	}
	if res.Detail == "" {
		t.Fatal("连接失败时 detail 不应为空")
	}
}

// TestProbeHeartbeatDispatch 验证 probe 按组件类型分发到心跳读取。
func TestProbeHeartbeatDispatch(t *testing.T) {
	dir := t.TempDir()
	spec := componentSpec{Name: "plumb", Kind: probeKindHeartbeat, File: "plumb.json", MaxAge: 45 * time.Second}
	res := probe(context.Background(), spec, dir, dir, time.Now())
	if res.OK {
		t.Fatalf("心跳文件不存在时应判失败，实际 %+v", res)
	}
}

// TestProbeUnknownKind 验证未知探测类型不会 panic。
func TestProbeUnknownKind(t *testing.T) {
	dir := t.TempDir()
	res := probe(context.Background(), componentSpec{Name: "x", Kind: "weird"}, dir, dir, time.Now())
	if res.OK {
		t.Fatalf("未知探测类型应判失败，实际 %+v", res)
	}
}

// TestProbeHTTPTimeout 验证请求超时会被识别为失败（客户端 3s 超时）。
func TestProbeHTTPTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(150 * time.Millisecond)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	// 用一个立即超时的 context，模拟探测整体超时。
	ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
	defer cancel()
	res := probeHTTP(ctx, srv.URL)
	if res.OK {
		t.Fatalf("超时应判失败，实际 %+v", res)
	}
}
