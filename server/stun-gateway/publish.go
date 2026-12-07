package main

// 端点发布协调器。
//
// 之前每次端点变化都 `go publish(...)`，配置热加载/多服务器回包会让多次发布
// 并发执行、互相踩踏（DNS 记录被旧值覆盖、notify 刷屏）。1.3.0 起收敛成单协程：
//
//	消费「期望端点 / 重发请求」→ 写 endpoint.json（原子）→ notify → on-change-cmd（30s）
//	→ DNS（10s）；任一步失败按 2s→5min 指数退避重试直到成功，成功清零。
//
// 端点变化、配置热加载、IPv6 变化、每 10min 对账、POST /reconcile 都只向通道
// 投递「最新期望值」，协调器串行执行，天然去重且不会并发发布。
// 所有对外 HTTP 都使用带 Timeout 的 client，禁止 DefaultClient。

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	publishMinBackoff     = 2 * time.Second
	publishMaxBackoff     = 5 * time.Minute
	publishReconcileEvery = 10 * time.Minute
	notifyHTTPTimeout     = 10 * time.Second
	dnsAPIHTTPTimeout     = 15 * time.Second
	onChangeCmdTimeout    = 30 * time.Second
	dnsPublishTimeout     = 10 * time.Second
)

// 所有对外 HTTP 客户端都显式带超时，避免请求永久挂起拖死发布协调器。
var (
	notifyHTTPClient = &http.Client{Timeout: notifyHTTPTimeout}
	dnsHTTPClient    = &http.Client{Timeout: dnsAPIHTTPTimeout}
)

// publishPayload 是 endpoint.json 的内容。
// 1.3.2 起按协议族分开：v4 只可能是 IPv4 打洞端点，v6 是 IPv6 直连端点（未启用直连时为 v6 映射）。
type publishPayload struct {
	Type      string    `json:"type"`
	V4        string    `json:"v4,omitempty"`
	V6        string    `json:"v6,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
	Source    string    `json:"source"`
}

// writeFileAtomic 原子写文件：同目录临时文件 → fsync → rename。
// 进程被杀/掉电时不会留下半个 JSON，避免管理端读到坏文件。
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }() // rename 成功后 Remove 失败无妨
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// publishRequest 是一次发布意图：协调器总是发布「最新」请求。
// 发布内容由发布时刻的 v4/v6 端点状态决定（不再固定携带单个 endpoint）。
type publishRequest struct {
	Reason      string
	RequestedAt time.Time
}

// publishStatus 是发布状态快照（/status、/readyz 用）。
type publishStatus struct {
	LastPublish time.Time
	LastValue   string
	LastError   string
	Retries     int
	NextRetry   time.Time
	InFlight    bool
	LastReason  string
}

var (
	pubMu  sync.Mutex
	pubCur publishStatus
)

func publishSnapshot() publishStatus {
	pubMu.Lock()
	defer pubMu.Unlock()
	return pubCur
}

func setPublishInFlight(inFlight bool) {
	pubMu.Lock()
	pubCur.InFlight = inFlight
	pubMu.Unlock()
}

func setPublishSuccess(req publishRequest, value string, at time.Time) {
	pubMu.Lock()
	pubCur.LastPublish = at
	pubCur.LastValue = value
	pubCur.LastError = ""
	pubCur.Retries = 0
	pubCur.NextRetry = time.Time{}
	pubCur.InFlight = false
	pubCur.LastReason = req.Reason
	pubMu.Unlock()
}

func setPublishFailure(err error, retries int, next time.Time) {
	pubMu.Lock()
	pubCur.LastError = err.Error()
	pubCur.Retries = retries
	pubCur.NextRetry = next
	pubCur.InFlight = false
	pubMu.Unlock()
}

// publishBackoffState 是发布失败退避状态机：2s 起步、逐次翻倍、封顶 5min；
// 发布成功后清零，下次失败重新从 2s 开始。
type publishBackoffState struct {
	retries int
}

// failed 记录一次失败，返回下一次重试前应等待的时长。
func (b *publishBackoffState) failed() time.Duration {
	b.retries++
	delay := publishMinBackoff
	for i := 1; i < b.retries; i++ {
		delay *= 2
		if delay >= publishMaxBackoff {
			delay = publishMaxBackoff
			break
		}
	}
	if delay > publishMaxBackoff {
		delay = publishMaxBackoff
	}
	return delay
}

func (b *publishBackoffState) reset() {
	b.retries = 0
}

// publishReqCh 只保留最新一条待发布请求（容量 1，新的直接替换旧的）。
var publishReqCh = make(chan publishRequest, 1)

// lastRequestedKey 记录最近一次投递的发布内容键（v4|v6），用于把端点抖动去重：
// 只要 v4/v6 槽内容没变，current 端点来回跳（例如 v4/v6 抖动）就不重复写 DNS。
var lastRequestedKey atomic.Value // string

// requestPublish 向发布协调器投递一次「按当前 v4/v6 端点发布」的请求：
//   - 没有任何可用端点时忽略（不发布空记录，保留 DNS 里的旧值直到有新端点）；
//   - 端点变化类事件只在与上次投递的 v4|v6 键不同时才真正投递；
//   - 配置热加载 / 手动对账等强制事件总是投递。
func requestPublish(reason string) {
	key := publishedKey()
	if key == "|" {
		return
	}
	if reason == "端点变化" {
		if v := lastRequestedKey.Load(); v != nil && v.(string) == key {
			return
		}
	}
	lastRequestedKey.Store(key)
	req := publishRequest{
		Reason:      reason,
		RequestedAt: time.Now(),
	}
	select {
	case publishReqCh <- req:
		return
	default:
	}
	// 通道里已有旧请求：丢弃旧的，保证最新值优先
	select {
	case <-publishReqCh:
	default:
	}
	select {
	case publishReqCh <- req:
	default:
	}
}

// publishCoordinator 是唯一的发布协程，串行执行全部发布步骤。
func publishCoordinator() {
	backoff := &publishBackoffState{}
	reconcile := time.NewTicker(publishReconcileEvery)
	defer reconcile.Stop()

	var pending *publishRequest
	var nextAttempt time.Time

	newReconcileRequest := func() *publishRequest {
		if publishedKey() == "|" {
			return nil
		}
		return &publishRequest{
			Reason:      "定期对账重发",
			RequestedAt: time.Now(),
		}
	}

	for {
		if pending == nil {
			select {
			case req := <-publishReqCh:
				pending = &req
				backoff.reset()
				nextAttempt = time.Time{}
			case <-reconcile.C:
				if req := newReconcileRequest(); req != nil {
					pending = req
					backoff.reset()
					nextAttempt = time.Time{}
				}
			}
			continue
		}

		// 退避等待期间收到新请求（端点又变了 / 手动对账）：换成最新值并立即重试
		if !nextAttempt.IsZero() && time.Now().Before(nextAttempt) {
			timer := time.NewTimer(time.Until(nextAttempt))
			select {
			case req := <-publishReqCh:
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				pending = &req
				backoff.reset()
				nextAttempt = time.Time{}
			case <-reconcile.C:
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				if req := newReconcileRequest(); req != nil {
					pending = req
				}
				backoff.reset()
				nextAttempt = time.Time{}
			case <-timer.C:
			}
			continue
		}

		req := *pending
		setPublishInFlight(true)
		value, err := doPublish(req)
		now := time.Now()
		if err != nil {
			delay := backoff.failed()
			nextAttempt = now.Add(delay)
			setPublishFailure(err, backoff.retries, nextAttempt)
			log.Printf("端点发布失败（第 %d 次，%s 后重试）：%v", backoff.retries, delay.Round(time.Second), err)
			continue
		}
		backoff.reset()
		nextAttempt = time.Time{}
		setPublishSuccess(req, value, now)
		pending = nil
		log.Printf("端点发布成功：%s（原因：%s）", value, req.Reason)
	}
}

// doPublish 执行一次完整发布：状态文件 → notify → on-change-cmd → DNS。
// 任一步失败立即返回错误，由协调器退避重试（每步都幂等）。
// 返回最终渲染出的公告板记录内容。
func doPublish(req publishRequest) (string, error) {
	publishAt := time.Now()
	v4, v6 := publishedV4(), publishedV6()

	cfg := currentConfig()
	value := renderRecord(cfg.DNS, v4, v6, publishAt)

	// 1) 原子写 endpoint.json（v4/v6 分槽，管理台/自愈对账读取）
	if *stateFile != "" {
		payload := publishPayload{Type: "endpoint", V4: v4, V6: v6, UpdatedAt: publishAt, Source: "stun"}
		data, err := json.MarshalIndent(payload, "", "  ")
		if err != nil {
			return "", fmt.Errorf("序列化端点状态失败: %w", err)
		}
		if err := writeFileAtomic(*stateFile, data, 0o644); err != nil {
			return "", fmt.Errorf("写端点状态文件 %s 失败: %w", *stateFile, err)
		}
	}

	// 2) notify（ntfy 等）
	notify := *notifyURL
	if cfg.NotifyURL != "" {
		notify = cfg.NotifyURL
	}
	if notify != "" {
		if err := postNotify(notify, v4, v6, publishAt); err != nil {
			return "", err
		}
	}

	// 3) on-change-cmd（30s 超时）
	if *onChangeCmd != "" {
		if err := runOnChangeCmd(*onChangeCmd, v4, v6); err != nil {
			return "", err
		}
	}

	// 4) DNS 公告板（10s 超时；ts 用发布时刻）
	d := cfg.DNS
	if d.Enabled && strings.TrimSpace(d.Provider) != "" && strings.TrimSpace(d.Record) != "" {
		ctx, cancel := context.WithTimeout(context.Background(), dnsPublishTimeout)
		err := publishDNSValue(ctx, d, value)
		cancel()
		if err != nil {
			lastDNSErr.Store(err.Error())
			return "", fmt.Errorf("DNS 发布失败（%s %s）: %w", d.Provider, d.Record, err)
		}
		lastDNSErr.Store("")
		lastDNSOK.Store(time.Now().Format(time.RFC3339))
	}
	return value, nil
}

// postNotify 发送端点变更通知（10s 超时）。
func postNotify(notify, v4, v6 string, at time.Time) error {
	lines := ""
	if v4 != "" {
		lines += "\nv4=" + v4
	}
	if v6 != "" {
		lines += "\nv6=" + v6
	}
	body := fmt.Sprintf("隧道端点已更新%s\n时间=%s", lines, at.Format(time.RFC3339))
	req, err := http.NewRequest("POST", notify, strings.NewReader(body))
	if err != nil {
		return fmt.Errorf("构造通知请求失败: %w", err)
	}
	req.Header.Set("Title", "Homing endpoint changed")
	req.Header.Set("Tags", "homing")
	resp, err := notifyHTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("发送端点通知失败: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("端点通知返回 HTTP %d", resp.StatusCode)
	}
	return nil
}

// runOnChangeCmd 执行端点变更命令（30s 超时，超时会杀掉整个进程组）。
// 环境变量：STUN_V4 / STUN_V6 分别是发布用的 v4/v6 端点；STUN_IP/STUN_PORT/STUN_ENDPOINT
// 兼容旧脚本，取 v4 优先、其次 v6 的主端点。
func runOnChangeCmd(command, v4, v6 string) error {
	ctx, cancel := context.WithTimeout(context.Background(), onChangeCmdTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", command)
	primary := v4
	if primary == "" {
		primary = v6
	}
	ip, port := "", ""
	if primary != "" {
		if host, p, err := net.SplitHostPort(primary); err == nil {
			ip, port = strings.Trim(host, "[]"), p
		}
	}
	cmd.Env = append(os.Environ(),
		"STUN_IP="+ip,
		"STUN_PORT="+port,
		"STUN_ENDPOINT="+primary,
		"STUN_V4="+v4,
		"STUN_V6="+v6,
	)
	out, err := cmd.CombinedOutput()
	if ctx.Err() == context.DeadlineExceeded {
		return fmt.Errorf("on-change 命令超时（%s）", onChangeCmdTimeout)
	}
	if err != nil {
		return fmt.Errorf("on-change 命令失败: %w（输出：%s）", err, truncate(strings.TrimSpace(string(out)), 200))
	}
	return nil
}
