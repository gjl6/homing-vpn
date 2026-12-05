// Package selfproxy 访问「隧道内代理自助接口」（由服务端管理台提供）。
//
// 客户端通过隧道访问 http://10.8.0.1:51822/api/self/proxy，服务端按 WireGuard
// 源地址识别客户端；没开权限时返回 403 + 中文提示。字段与 Android SelfProxy.kt 对齐。
package selfproxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"homing/client-win/internal/profile"
)

// Status 代理自助接口返回的状态。
type Status struct {
	Allowed       bool   `json:"allowed"`
	Enabled       bool   `json:"enabled"`
	GlobalEnabled bool   `json:"globalEnabled"`
	SelfService   bool   `json:"selfService"`
	Name          string `json:"name"`
	Message       string `json:"message"`
}

// Client 代理自助接口客户端。
type Client struct {
	BaseURL string
	HTTP    *http.Client
}

// DefaultTimeout 是默认的请求超时（经隧道，太短会误判）。
const DefaultTimeout = 3 * time.Second

// New 创建客户端；selfAPI 为空时使用 profile.DefaultSelfAPI。
func New(selfAPI string) *Client {
	base := strings.TrimSpace(selfAPI)
	if base == "" {
		base = profile.DefaultSelfAPI
	}
	base = NormalizeBase(base)
	return &Client{
		BaseURL: base,
		HTTP:    &http.Client{Timeout: DefaultTimeout},
	}
}

// NormalizeBase 规范化自助接口地址（补 http://、去末尾斜杠）。
func NormalizeBase(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		s = profile.DefaultSelfAPI
	}
	if !strings.Contains(s, "://") {
		s = "http://" + s
	}
	return strings.TrimRight(s, "/")
}

// Fetch 查询代理状态（GET /api/self/proxy）。
func (c *Client) Fetch(ctx context.Context) (Status, error) {
	return c.do(ctx, http.MethodGet, nil)
}

// SetEnabled 打开 / 关闭代理出口（POST /api/self/proxy {"enabled":bool}）。
func (c *Client) SetEnabled(ctx context.Context, enabled bool) (Status, error) {
	body, _ := json.Marshal(map[string]bool{"enabled": enabled})
	return c.do(ctx, http.MethodPost, body)
}

func (c *Client) do(ctx context.Context, method string, body []byte) (Status, error) {
	var st Status
	if c == nil {
		return st, fmt.Errorf("自助接口未初始化")
	}
	if c.HTTP == nil {
		c.HTTP = &http.Client{Timeout: DefaultTimeout}
	}
	url := NormalizeBase(c.BaseURL) + "/api/self/proxy"
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, reader)
	if err != nil {
		return st, fmt.Errorf("构造请求失败: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return st, fmt.Errorf("访问自助接口失败（隧道可能未连上）: %w", err)
	}
	defer resp.Body.Close()
	text, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return st, fmt.Errorf("%s", errorMessage(text, resp.StatusCode))
	}
	if err := json.Unmarshal(text, &st); err != nil {
		return st, fmt.Errorf("自助接口返回的 JSON 无法解析: %w", err)
	}
	return st, nil
}

// errorMessage 从错误响应里提取服务端中文提示（对应 Android 的 errorMessage）。
func errorMessage(text []byte, code int) string {
	var obj struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(text, &obj) == nil && strings.TrimSpace(obj.Error) != "" {
		return obj.Error
	}
	return fmt.Sprintf("服务端返回 %d", code)
}

// Describe 返回一行状态描述（界面用）。
func (s Status) Describe() string {
	switch {
	case !s.Allowed:
		if s.Message != "" {
			return "未授权：" + s.Message
		}
		return "未授权（服务端未开放代理自助）"
	case s.Enabled:
		return "已开启"
	default:
		return "已关闭"
	}
}
