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
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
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

// publishPayload 是 endpoint.json 的内容（保持旧字段兼容管理端）。
type publishPayload struct {
	Type      string    `json:"type"`
	V4        string    `json:"v4,omitempty"`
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
type publishRequest struct {
	Endpoint    Endpoint
	Value       string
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

func setPublishSuccess(req publishRequest, at time.Time) {
	pubMu.Lock()
	pubCur.LastPublish = at
	pubCur.LastValue = req.Value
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

// requestPublish 向发布协调器投递「最新期望端点」；没有端点时忽略。
func requestPublish(reason string) {
	ep := getEndpoint()
	if ep == nil {
		return
	}
	req := publishRequest{
		Endpoint:    *ep,
		Value:       ep.Address,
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
		ep := getEndpoint()
		if ep == nil {
			return nil
		}
		return &publishRequest{
			Endpoint:    *ep,
			Value:       ep.Address,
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
		err := doPublish(req)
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
		setPublishSuccess(req, now)
		pending = nil
		log.Printf("端点发布成功：%s（原因：%s）", req.Value, req.Reason)
	}
}

// doPublish 执行一次完整发布：状态文件 → notify → on-change-cmd → DNS。
// 任一步失败立即返回错误，由协调器退避重试（每步都幂等）。
func doPublish(req publishRequest) error {
	publishAt := time.Now()
	ep := req.Endpoint
	value := req.Value
	if value == "" {
		value = ep.Address
	}

	// 1) 原子写 endpoint.json
	if *stateFile != "" {
		payload := publishPayload{Type: "endpoint", V4: value, UpdatedAt: ep.UpdatedAt, Source: ep.Source}
		data, err := json.MarshalIndent(payload, "", "  ")
		if err != nil {
			return fmt.Errorf("序列化端点状态失败: %w", err)
		}
		if err := writeFileAtomic(*stateFile, data, 0o644); err != nil {
			return fmt.Errorf("写端点状态文件 %s 失败: %w", *stateFile, err)
		}
	}

	cfg := currentConfig()

	// 2) notify（ntfy 等）
	notify := *notifyURL
	if cfg.NotifyURL != "" {
		notify = cfg.NotifyURL
	}
	if notify != "" {
		if err := postNotify(notify, ep, publishAt); err != nil {
			return err
		}
	}

	// 3) on-change-cmd（30s 超时）
	if *onChangeCmd != "" {
		if err := runOnChangeCmd(*onChangeCmd, ep); err != nil {
			return err
		}
	}

	// 4) DNS 公告板（10s 超时；ts 用发布时刻）
	d := cfg.DNS
	if d.Enabled && strings.TrimSpace(d.Provider) != "" && strings.TrimSpace(d.Record) != "" {
		ctx, cancel := context.WithTimeout(context.Background(), dnsPublishTimeout)
		err := publishDNS(ctx, d, value, publishAt)
		cancel()
		if err != nil {
			lastDNSErr.Store(err.Error())
			return fmt.Errorf("DNS 发布失败（%s %s）: %w", d.Provider, d.Record, err)
		}
		lastDNSErr.Store("")
		lastDNSOK.Store(time.Now().Format(time.RFC3339))
	}
	return nil
}

// postNotify 发送端点变更通知（10s 超时）。
func postNotify(notify string, ep Endpoint, at time.Time) error {
	body := fmt.Sprintf("隧道端点已更新\nv4=%s\n时间=%s", ep.Address, at.Format(time.RFC3339))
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
func runOnChangeCmd(command string, ep Endpoint) error {
	ctx, cancel := context.WithTimeout(context.Background(), onChangeCmdTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", command)
	cmd.Env = append(os.Environ(),
		"STUN_IP="+ep.IP,
		fmt.Sprintf("STUN_PORT=%d", ep.Port),
		"STUN_ENDPOINT="+ep.Address,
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
