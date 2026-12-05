//go:build windows

// Package daemon 是客户端核心状态机（单 goroutine 主循环）：
//
//   - 连接 / 断开 / 手动强制重建命令都投递到主循环执行，避免并发改隧道状态；
//   - 每 2 秒一次 tick：采集隧道状态、跑隧道内 UDP 探针（活跃 10s / 空闲 30s）、
//     检查物理网络签名（换网 → 2s 防抖 → 整条重建）、观察握手；
//   - 任意一次探针没回包 → 进入疑似故障：查 DNS TXT 公告板，端点变了立即热换，
//     没变继续快探；宽限期（换网后 3 分钟内缩短到 12s）后尝试切端点 / 软重建，
//     再不行进入完整恢复（强制刷新公告板 + 整条重建）；
//   - 重建后 12s 仍无握手 → 自动再重建（最多 2 次）。
//
// 所有依赖（建隧道 / 查公告板 / 网络签名 / 探针）都通过 Deps 注入，
// 便于用 fake 做单元测试（测试机不需要管理员权限，也不真的动网络）。
package daemon

import (
	"encoding/binary"
	"fmt"
	"math/rand"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"homing/client-win/internal/discovery"
	"homing/client-win/internal/profile"
	"homing/client-win/internal/tunnel"
)

// 与 Android 2.3.6 / UOS 2.1.1 对齐的常量。
const (
	MaxEvents          = 200
	trafficActiveBytes = 1024
	forceActiveDur     = 60 * time.Second
	txtQueryMinGap     = 10 * time.Second
	probeStartGrace    = 10 * time.Second
	defaultTick        = 2 * time.Second
)

// 换网自动重建（对齐 Android 2.4.2）。
const (
	netDebounce      = 2 * time.Second
	netRebuildMinGap = 10 * time.Second
	netRebuildRetry  = 5 * time.Second
	netDebounceSlack = 500 * time.Millisecond
	// 换网后 3 分钟内的疑似故障宽限缩短为 12s（网络刚变时不要慢慢等）。
	netSuspectWindow = 3 * time.Minute
	netSuspectGrace  = 12 * time.Second
	// 重建后 12s 还没有握手就再重建一次（最多 2 次）。
	rebuildNoHandshake = 12 * time.Second
	rebuildMaxRetries  = 2
)

// Tunnel 是 daemon 对隧道实例的最小依赖（tunnel.Tunnel 满足该接口）。
type Tunnel interface {
	Status() tunnel.Status
	SetEndpoint(hostport string, peerIndex int) (string, error)
	Down() error
	Kind() string
}

// Deps 注入的运行依赖。
type Deps struct {
	// Up 建立隧道（返回隧道实例）。必填。
	Up func(p *profile.Profile) (Tunnel, error)
	// Discover 查询公告板；nil 时用系统实现（需要物理网络参数由调用方在闭包里准备好）。
	Discover func(p *profile.Profile) discovery.Result
	// HasIPv6 判断本机是否有公网 IPv6；nil 时用 discovery.HasGlobalIPv6。
	HasIPv6 func() bool
	// NetSignature 采集物理网络签名：sig 为稳定字符串，hasDefault 表示有默认路由，
	// ok=false 表示本轮采集失败（跳过，不能当成没网）。nil 时跳过换网检测。
	NetSignature func() (sig string, hasDefault bool, ok bool)
	// NetSummary 网络状态摘要（日志用），可为 nil。
	NetSummary func() string
	// Probe 隧道内 UDP 探针；nil 时用默认实现。
	Probe func(host string, port int, timeout time.Duration) bool
	// Logf 日志回调（同时会进入 events）；可为 nil。
	Logf func(line string)
	// Now 时间源（测试注入）；nil 时用 time.Now。
	Now func() time.Time
	// TickInterval 主循环 tick 间隔；默认 2s。
	TickInterval time.Duration
	// RebuildDelay 整条重建时拆除旧适配器后的等待时间；
	// 0 表示用默认 200ms（测试可传 1ns 避免真的睡）。
	RebuildDelay time.Duration
}

func (d Deps) now() time.Time {
	if d.Now != nil {
		return d.Now()
	}
	return time.Now()
}

func (d Deps) tickInterval() time.Duration {
	if d.TickInterval > 0 {
		return d.TickInterval
	}
	return defaultTick
}

func (d Deps) hasIPv6() bool {
	if d.HasIPv6 != nil {
		return d.HasIPv6()
	}
	return discovery.HasGlobalIPv6()
}

// Event 一条关键事件（带时间戳，给 UI 显示）。
type Event struct {
	Time time.Time
	Text string
}

// ProbeStatus 探针状态。
type ProbeStatus struct {
	Enabled         bool   `json:"enabled"`
	State           string `json:"state"` // active | idle | suspect | off
	IntervalSeconds int    `json:"intervalSeconds,omitempty"`
	Failures        int    `json:"failures,omitempty"`
	LastReplyUnix   int64  `json:"lastReplyUnix,omitempty"`
	Note            string `json:"note,omitempty"`
}

// DiscoveryStatus 公告板状态。
type DiscoveryStatus struct {
	Enabled        bool   `json:"enabled"`
	Record         string `json:"record,omitempty"`
	AutoFollow     bool   `json:"autoFollow"`
	Preferred      string `json:"preferred,omitempty"`
	V4             string `json:"v4,omitempty"`
	V6             string `json:"v6,omitempty"`
	TS             string `json:"ts,omitempty"`
	Source         string `json:"source,omitempty"`
	LastOKUnix     int64  `json:"lastOkUnix,omitempty"`
	LastErr        string `json:"lastErr,omitempty"`
	LastChangeUnix int64  `json:"lastChangeUnix,omitempty"`
	Fetching       bool   `json:"fetching,omitempty"`
}

// NetworkStatus 物理网络状态。
type NetworkStatus struct {
	HasDefault       bool   `json:"hasDefault"`
	Fingerprint      string `json:"fingerprint,omitempty"`
	LastChangeUnix   int64  `json:"lastChangeUnix,omitempty"`
	PendingRebuild   bool   `json:"pendingRebuild,omitempty"`
	LastSummary      string `json:"lastSummary,omitempty"`
	RebuildCount     int    `json:"rebuildCount,omitempty"`
	LastRebuildUnix  int64  `json:"lastRebuildUnix,omitempty"`
	LastRebuildCause string `json:"lastRebuildCause,omitempty"`
	RetryCount       int    `json:"retryCount,omitempty"`
}

// Status 是给 UI 的状态快照。
type Status struct {
	Connected           bool            `json:"connected"`
	Connecting          bool            `json:"connecting"`
	ProfileName         string          `json:"profileName,omitempty"`
	Backend             string          `json:"backend,omitempty"`
	Endpoint            string          `json:"endpoint,omitempty"`
	HandshakeAgeSeconds int             `json:"handshakeAgeSeconds"`
	LatestHandshakeUnix int64           `json:"latestHandshakeUnix,omitempty"`
	RxBytes             int64           `json:"rxBytes"`
	TxBytes             int64           `json:"txBytes"`
	Candidates          []string        `json:"candidates,omitempty"`
	Probe               ProbeStatus     `json:"probe"`
	Discovery           DiscoveryStatus `json:"discovery"`
	Network             NetworkStatus   `json:"network"`
	Events              []string        `json:"events,omitempty"`
	LastError           string          `json:"lastError,omitempty"`
	SinceUnix           int64           `json:"sinceUnix,omitempty"`
	// SelfProxy 由 app 层填充（daemon 不直接访问代理接口）。
	SelfProxyNote string `json:"selfProxyNote,omitempty"`
}

type commandKind int

const (
	cmdConnect commandKind = iota
	cmdDisconnect
	cmdForceRebuild
)

type command struct {
	kind    commandKind
	profile *profile.Profile
	reason  string
	reply   chan error
}

type probeResult struct {
	ok  bool
	seq uint64
}

type discResult struct {
	res     discovery.Result
	purpose string // initial | suspect | manual
}

// Runner 客户端核心状态机。
type Runner struct {
	deps Deps

	cmdCh   chan command
	stopCh  chan struct{}
	doneCh  chan struct{}
	probeCh chan probeResult
	discCh  chan discResult

	mu     sync.Mutex
	status Status
	events []Event

	// ---- 以下字段只在主循环里读写 ----
	p            *profile.Profile
	tun          Tunnel
	probeCfg     profile.Probe
	connectStart time.Time

	candidates []string
	candIdx    int
	lastRotate time.Time
	lastProbe  time.Time

	lastRxBytes      int64
	lastTxBytes      int64
	lastTrafficAt    time.Time
	activeForceUntil time.Time

	probeInFlight      bool
	probeSeq           uint64
	probeNextAt        time.Time
	probeMode          string
	probeFailures      int
	probeEverSucceeded bool
	lastProbeReply     time.Time

	suspectStage    int
	suspectAt       time.Time
	suspectDeadline time.Time
	lastTxtQuery    time.Time

	handshakeSeen      bool
	lastNoHandshakeLog time.Time
	lastLossLog        time.Time
	v6CheckedAt        time.Time
	v6Usable           bool
	lastV6WarnAt       time.Time

	// 公告板异步查询
	discInFlight    bool
	discPurpose     string
	discNextAt      time.Time
	discEverFetched bool
	lastDisc        discovery.Result

	// 换网检测
	netSig               string
	netSigReady          bool
	netHasDefault        bool
	netPendingSig        string
	netPendingAt         time.Time
	netLastRebuild       time.Time
	netLastChange        time.Time
	netNoRouteLogged     bool
	netRetryAt           time.Time
	pendingRebuild       bool
	pendingRebuildReason string

	// 重建后 12s 无握手看门狗
	rebuildWatchAt       time.Time
	rebuildWatchAttempts int

	lastError string
}

// New 创建 Runner。
func New(deps Deps) *Runner {
	return &Runner{
		deps:    deps,
		cmdCh:   make(chan command, 8),
		stopCh:  make(chan struct{}),
		doneCh:  make(chan struct{}),
		probeCh: make(chan probeResult, 8),
		discCh:  make(chan discResult, 4),
		status:  Status{HandshakeAgeSeconds: -1},
	}
}

// Done 返回主循环退出信号。
func (r *Runner) Done() <-chan struct{} { return r.doneCh }

// Run 进入主循环（阻塞，直到 Stop）。
func (r *Runner) Run() {
	defer close(r.doneCh)
	interval := r.deps.tickInterval()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-r.stopCh:
			r.shutdown()
			return
		case c := <-r.cmdCh:
			r.handleCommand(c)
		case res := <-r.probeCh:
			r.onProbeResult(res, r.deps.now())
			r.publish()
		case res := <-r.discCh:
			r.onDiscoveryResult(res, r.deps.now())
			r.publish()
		case <-ticker.C:
			r.tickAt(r.deps.now())
		}
	}
}

// Stop 请求退出主循环并等待完成。
func (r *Runner) Stop() {
	select {
	case <-r.stopCh:
		// 已经请求过
	default:
		close(r.stopCh)
	}
	select {
	case <-r.doneCh:
	case <-time.After(10 * time.Second):
	}
}

// shutdown 退出前拆隧道。
func (r *Runner) shutdown() {
	if r.tun != nil {
		r.event("客户端退出，拆除隧道并清理网络配置…")
		if err := r.tun.Down(); err != nil {
			r.event("拆除隧道时出现错误: %v", err)
		}
		r.tun = nil
	}
	r.mu.Lock()
	r.status.Connected = false
	r.status.Connecting = false
	r.mu.Unlock()
	r.event("客户端已退出，网络已清理")
	r.publish()
}

func (r *Runner) now() time.Time { return r.deps.now() }

func (r *Runner) handleCommand(c command) {
	var err error
	switch c.kind {
	case cmdConnect:
		err = r.connectNow(c.profile)
	case cmdDisconnect:
		err = r.disconnectNow()
	case cmdForceRebuild:
		err = r.forceRebuildNow(c.reason)
	}
	if c.reply != nil {
		c.reply <- err
	}
}

// Connect 连接指定配置（同步等待隧道建立完成）。
func (r *Runner) Connect(p *profile.Profile) error {
	if p == nil {
		return fmt.Errorf("配置为空")
	}
	reply := make(chan error, 1)
	select {
	case r.cmdCh <- command{kind: cmdConnect, profile: p, reply: reply}:
	case <-r.doneCh:
		return fmt.Errorf("客户端核心未运行")
	case <-time.After(5 * time.Second):
		return fmt.Errorf("客户端核心忙，连接请求未被受理")
	}
	select {
	case err := <-reply:
		return err
	case <-r.doneCh:
		return fmt.Errorf("客户端核心已退出")
	case <-time.After(120 * time.Second):
		return fmt.Errorf("等待连接结果超时")
	}
}

// Disconnect 断开连接。
func (r *Runner) Disconnect() error {
	reply := make(chan error, 1)
	select {
	case r.cmdCh <- command{kind: cmdDisconnect, reply: reply}:
	case <-r.doneCh:
		return fmt.Errorf("客户端核心未运行")
	case <-time.After(5 * time.Second):
		return fmt.Errorf("客户端核心忙，断开请求未被受理")
	}
	select {
	case err := <-reply:
		return err
	case <-r.doneCh:
		return fmt.Errorf("客户端核心已退出")
	case <-time.After(60 * time.Second):
		return fmt.Errorf("等待断开结果超时")
	}
}

// ForceRebuild 强制重建（重新 down→up，不改变连接状态）。
func (r *Runner) ForceRebuild() error {
	reply := make(chan error, 1)
	select {
	case r.cmdCh <- command{kind: cmdForceRebuild, reply: reply}:
	case <-r.doneCh:
		return fmt.Errorf("客户端核心未运行")
	case <-time.After(5 * time.Second):
		return fmt.Errorf("客户端核心忙，重建请求未被受理")
	}
	select {
	case err := <-reply:
		return err
	case <-r.doneCh:
		return fmt.Errorf("客户端核心已退出")
	case <-time.After(120 * time.Second):
		return fmt.Errorf("等待重建结果超时")
	}
}

// Snapshot 返回状态快照（线程安全）。
func (r *Runner) Snapshot() Status {
	r.mu.Lock()
	defer r.mu.Unlock()
	st := r.status
	st.Events = append([]string{}, r.status.Events...)
	st.Candidates = append([]string{}, r.status.Candidates...)
	return st
}

// IsConnected 判断当前是否处于已连接状态。
func (r *Runner) IsConnected() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.status.Connected
}

// IsConnecting 判断是否正在连接 / 重建。
func (r *Runner) IsConnecting() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.status.Connecting
}

// event 记录事件：进内存列表、写 status、回调日志。
func (r *Runner) event(format string, args ...interface{}) {
	msg := fmt.Sprintf(format, args...)
	r.mu.Lock()
	r.events = append(r.events, Event{Time: r.deps.now(), Text: msg})
	if len(r.events) > MaxEvents {
		r.events = r.events[len(r.events)-MaxEvents:]
	}
	r.mu.Unlock()
	if r.deps.Logf != nil {
		r.deps.Logf(msg)
	}
}

// publish 把内部状态汇总到 status（主循环末尾调用）。
func (r *Runner) publish() {
	r.mu.Lock()
	defer r.mu.Unlock()
	st := &r.status
	// 事件
	lines := make([]string, 0, len(r.events))
	for _, e := range r.events {
		lines = append(lines, e.Time.Format("15:04:05")+" "+e.Text)
	}
	if len(lines) > 80 {
		lines = lines[len(lines)-80:]
	}
	st.Events = lines
	st.LastError = r.lastError
	st.Probe = r.probeStatusLocked()
	st.Discovery = r.discoveryStatusLocked()
	st.Network = r.networkStatusLocked()
	st.Candidates = append([]string{}, r.candidates...)
	// 隧道实时状态
	if r.tun != nil {
		ts := r.tun.Status()
		st.Connected = ts.Running
		st.Backend = ts.Backend
		st.Endpoint = ts.Endpoint
		st.HandshakeAgeSeconds = ts.HandshakeAgeSeconds
		st.LatestHandshakeUnix = ts.LatestHandshakeUnix
		st.RxBytes = ts.RxBytes
		st.TxBytes = ts.TxBytes
		st.SinceUnix = ts.SinceUnix
	} else {
		st.Connected = false
		st.Backend = ""
		st.HandshakeAgeSeconds = -1
		st.RxBytes, st.TxBytes = 0, 0
	}
}

// ------------------------------- 连接 / 断开 -------------------------------

// connectNow 在主循环里真正建隧道。
func (r *Runner) connectNow(p *profile.Profile) error {
	if p == nil {
		return fmt.Errorf("配置为空")
	}
	if err := p.Normalize(); err != nil {
		r.fail(fmt.Sprintf("配置无效: %v", err))
		return err
	}
	if r.tun != nil {
		r.event("切换配置：先断开当前隧道")
		if err := r.tun.Down(); err != nil {
			r.event("断开旧隧道时出现错误（继续）: %v", err)
		}
		r.tun = nil
	}
	r.p = p
	r.lastError = ""
	r.mu.Lock()
	r.status.Connecting = true
	r.status.Connected = false
	r.status.ProfileName = p.Name
	r.status.LastError = ""
	r.mu.Unlock()
	r.event("正在连接配置「%s」…", p.Name)
	r.publish()

	nt, err := r.deps.Up(p)
	if err != nil {
		r.lastError = err.Error()
		r.mu.Lock()
		r.status.Connecting = false
		r.status.Connected = false
		r.mu.Unlock()
		r.event("连接失败: %v", err)
		r.publish()
		return err
	}
	r.tun = nt
	r.resetAfterConnect(r.now())
	r.event("已连接（backend=%s，端点=%s）", nt.Kind(), r.currentEndpoint())
	r.publish()
	return nil
}

// disconnectNow 在主循环里拆隧道。
func (r *Runner) disconnectNow() error {
	if r.tun == nil {
		r.mu.Lock()
		r.status.Connected = false
		r.status.Connecting = false
		r.mu.Unlock()
		r.publish()
		return nil
	}
	r.event("正在断开连接…")
	var err error
	if r.tun != nil {
		err = r.tun.Down()
	}
	r.tun = nil
	r.p = nil
	r.abortProbe()
	r.clearSuspect()
	r.rebuildWatchAt = time.Time{}
	r.netSigReady = false
	r.pendingRebuild = false
	r.mu.Lock()
	r.status.Connected = false
	r.status.Connecting = false
	r.status.Endpoint = ""
	r.status.RxBytes, r.status.TxBytes = 0, 0
	r.status.HandshakeAgeSeconds = -1
	r.mu.Unlock()
	if err != nil {
		r.event("断开时出现错误: %v", err)
	} else {
		r.event("已断开，网络已还原")
	}
	r.publish()
	return nil
}

// forceRebuildNow 在主循环里执行手动强制重建。
func (r *Runner) forceRebuildNow(reason string) error {
	if r.tun == nil || r.p == nil {
		return fmt.Errorf("当前未连接，无法重建")
	}
	if reason == "" {
		reason = "手动强制重建"
	}
	r.event("收到强制重建请求")
	return r.rebuildNow(reason, "manual")
}

// resetAfterConnect 连接成功后重置全部健康状态。
func (r *Runner) resetAfterConnect(now time.Time) {
	r.abortProbe()
	r.connectStart = now
	r.probeCfg = r.p.Probe
	r.candidates = r.filterCandidates(r.p.CandidateEndpoints(), now)
	r.candIdx = 0
	r.lastRotate = time.Time{}
	r.lastProbe = time.Time{}
	r.lastRxBytes, r.lastTxBytes = 0, 0
	r.lastTrafficAt = now
	r.activeForceUntil = now.Add(forceActiveDur)
	r.probeFailures = 0
	r.probeEverSucceeded = false
	r.lastProbeReply = time.Time{}
	r.probeMode = ""
	r.probeNextAt = now.Add(probeStartGrace)
	r.clearSuspect()
	r.handshakeSeen = false
	r.lastNoHandshakeLog = time.Time{}
	r.lastLossLog = time.Time{}
	r.v6CheckedAt = time.Time{}
	r.lastV6WarnAt = time.Time{}
	r.discEverFetched = false
	r.discInFlight = false
	r.discPurpose = ""
	r.discNextAt = now.Add(3 * time.Second)
	r.rebuildWatchAt = time.Time{}
	r.rebuildWatchAttempts = 0
	r.pendingRebuild = false
	r.netPendingAt = time.Time{}
	r.netSigReady = false
	r.captureNetBaseline(now)
	if !r.probeCfg.Enabled {
		r.event("隧道探针已关闭（退回握手 180s 判定）")
	} else {
		r.event("健康探针：活跃 %ds / 空闲 %ds（%d 次无回包确认，超时 %dms，疑似宽限 %ds）",
			r.probeCfg.Interval, r.probeCfg.IdleInterval, r.probeCfg.Failures,
			r.probeCfg.TimeoutMs, r.probeCfg.SoftGrace)
	}
	if r.p.Discovery.Enabled {
		r.event("端点自动发现: 记录=%s 自动跟随=%v 间隔=%ds（健康时不轮询）",
			r.p.Discovery.Record, r.p.Discovery.AutoFollow, r.p.Discovery.Interval)
	} else {
		r.event("配置未启用公告板自动发现")
	}
}

// captureNetBaseline 记录当前物理网络签名作为基线。
func (r *Runner) captureNetBaseline(now time.Time) {
	if r.deps.NetSignature == nil {
		return
	}
	sig, hasDefault, ok := r.deps.NetSignature()
	if !ok {
		r.netSigReady = false
		return
	}
	r.netSig = sig
	r.netHasDefault = hasDefault
	r.netSigReady = true
	r.netPendingAt = time.Time{}
	if r.deps.NetSummary != nil {
		sum := r.deps.NetSummary()
		r.mu.Lock()
		r.status.Network.LastSummary = sum
		r.mu.Unlock()
	}
}

// ------------------------------- 主循环 tick -------------------------------

// tickAt 执行一次 2s 周期检查（单元测试可直接调用）。
func (r *Runner) tickAt(now time.Time) {
	// 0) 上次重建失败的重试。必须放在「没有隧道就返回」之前：
	// 重建失败时旧隧道已拆，此时 tun==nil，但重试仍要继续，否则会永远卡在失败状态。
	if r.pendingRebuild && !r.netRetryAt.IsZero() && !now.Before(r.netRetryAt) {
		r.netRetryAt = time.Time{}
		cause := r.pendingRebuildReason
		r.pendingRebuild = false
		r.event("上次重建未成功，重试重建（%s）", cause)
		if err := r.rebuildNow(cause, "retry"); err != nil {
			// 仍然失败：继续挂起重试。
			r.pendingRebuild = true
			r.pendingRebuildReason = cause
			r.netRetryAt = now.Add(netRebuildRetry)
			r.publish()
			return
		}
	}
	if r.tun == nil {
		r.publish()
		return
	}
	// 1) 换网检测（可能触发整条重建）。
	r.checkNetworkChange(now)
	if r.tun == nil {
		r.publish()
		return
	}
	// 2) 采集隧道状态。
	st := r.tun.Status()
	r.updateTraffic(st, now)
	r.updateProbeMode(now)
	r.scheduleProbe(now)
	r.checkHandshake(st, now)
	r.checkV6(st, now)
	r.checkRebuildWatchdog(st, now)
	r.checkHealth(st, now)
	r.maybeFetchDiscovery(now)
	r.publish()
}

// updateTraffic 根据 RX/TX 增量判断是否「活跃」。
func (r *Runner) updateTraffic(st tunnel.Status, now time.Time) {
	delta := (st.RxBytes - r.lastRxBytes) + (st.TxBytes - r.lastTxBytes)
	if delta >= trafficActiveBytes {
		r.lastTrafficAt = now
	}
	r.lastRxBytes, r.lastTxBytes = st.RxBytes, st.TxBytes
}

func (r *Runner) isIdle(now time.Time) bool {
	return now.After(r.activeForceUntil) &&
		now.Sub(r.lastTrafficAt) > time.Duration(r.probeCfg.IdleAfter)*time.Second
}

func (r *Runner) currentProbeInterval(now time.Time) int {
	if r.suspectStage > 0 {
		return r.probeCfg.RecoveryInterval
	}
	if r.isIdle(now) {
		return r.probeCfg.IdleInterval
	}
	return r.probeCfg.Interval
}

func (r *Runner) updateProbeMode(now time.Time) {
	if !r.probeCfg.Enabled {
		return
	}
	mode := "active"
	if r.suspectStage > 0 {
		mode = "suspect"
	} else if r.isIdle(now) {
		mode = "idle"
	}
	if mode == r.probeMode {
		return
	}
	old := r.probeMode
	r.probeMode = mode
	switch mode {
	case "active":
		r.event("探针切到活跃档（每 %ds）", r.probeCfg.Interval)
		if old == "idle" || old == "suspect" {
			r.probeNextAt = now
		}
	case "idle":
		r.event("探针切到空闲档（每 %ds）", r.probeCfg.IdleInterval)
	case "suspect":
		r.event("探针进入疑似故障快探（每 %ds）", r.probeCfg.RecoveryInterval)
	}
}

func (r *Runner) scheduleProbe(now time.Time) {
	if !r.probeCfg.Enabled || r.probeInFlight || r.tun == nil {
		return
	}
	if now.Before(r.probeNextAt) {
		return
	}
	interval := r.currentProbeInterval(now)
	r.probeNextAt = now.Add(time.Duration(interval) * time.Second)
	r.probeSeq++
	seq := r.probeSeq
	r.probeInFlight = true
	host, port, timeout := r.probeCfg.Host, r.probeCfg.Port, time.Duration(r.probeCfg.TimeoutMs)*time.Millisecond
	go func() {
		ok := r.probeOnce(host, port, timeout)
		r.probeCh <- probeResult{ok: ok, seq: seq}
	}()
}

// probeOnce 执行一次隧道内 UDP 探针（发给网关回显端口）。
func (r *Runner) probeOnce(host string, port int, timeout time.Duration) bool {
	if r.deps.Probe != nil {
		return r.deps.Probe(host, port, timeout)
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	conn, err := net.DialTimeout("udp", addr, timeout)
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	var payload [8]byte
	binary.LittleEndian.PutUint64(payload[:], uint64(time.Now().UnixNano())^rand.Uint64())
	if _, err := conn.Write(payload[:]); err != nil {
		return false
	}
	var buf [64]byte
	_, err = conn.Read(buf[:])
	return err == nil
}

// onProbeResult 处理探针结果（运行在主循环）。
func (r *Runner) onProbeResult(res probeResult, now time.Time) {
	if res.seq != r.probeSeq {
		return // 重建 / 换端点之前的旧结果，不代表当前隧道
	}
	r.probeInFlight = false
	if res.ok {
		r.lastProbeReply = now
		if !r.probeEverSucceeded {
			r.probeEverSucceeded = true
			r.event("隧道探针已连通（%s:%d）", r.probeCfg.Host, r.probeCfg.Port)
		}
		r.probeFailures = 0
		if r.suspectStage > 0 {
			hadStage := r.suspectStage
			r.clearSuspect()
			r.event("探针已恢复（之前处于疑似故障第 %d 阶段）", hadStage)
		}
		return
	}
	r.probeFailures++
	if !r.probeEverSucceeded {
		// 旧网关可能没有探针回显：不回退，靠握手 180s 判定。
		return
	}
	if now.Sub(r.connectStart) < probeStartGrace {
		return
	}
	if r.probeFailures < r.probeCfg.Failures || r.suspectStage > 0 {
		return
	}
	r.enterSuspect(now)
}

// enterSuspect 进入疑似故障：先查公告板，宽限期内只探不重建。
func (r *Runner) enterSuspect(now time.Time) {
	if r.suspectStage > 0 {
		return
	}
	r.suspectStage = 1
	r.suspectAt = now
	grace := time.Duration(r.probeCfg.SoftGrace) * time.Second
	note := ""
	// 换网后 3 分钟内：网络刚变，可疑程度更高，宽限缩短到 12s。
	if !r.netLastChange.IsZero() && now.Sub(r.netLastChange) < netSuspectWindow && grace > netSuspectGrace {
		grace = netSuspectGrace
		note = "（刚换网，宽限缩短为 12s）"
	}
	r.suspectDeadline = now.Add(grace)
	mode := "活跃"
	if r.isIdle(now) {
		mode = "空闲"
	}
	r.event("隧道探针无回包（%s档，%d 次），查公告板确认端点是否变化%s", mode, r.probeFailures, note)
	// 疑似故障立即查一次公告板。
	if r.p != nil && r.p.Discovery.Enabled {
		r.startDiscovery("suspect", now)
	} else {
		r.event("配置没有公告板，继续快探")
	}
}

// clearSuspect 清除疑似故障状态。
func (r *Runner) clearSuspect() {
	r.suspectStage = 0
	r.suspectAt = time.Time{}
	r.suspectDeadline = time.Time{}
}

// checkHealth 健康检查：探针优先；探针不可用时退回握手 180s + 候选轮换。
func (r *Runner) checkHealth(st tunnel.Status, now time.Time) {
	if r.probeCfg.Enabled && r.probeEverSucceeded {
		if r.suspectStage > 0 {
			r.advanceSuspect(st, now)
		}
		return
	}
	// 探针关闭 / 网关没有回显：握手 180s + 候选轮换。
	if r.p != nil && r.p.Discovery.Enabled && r.lastDiscOK() {
		if st.HandshakeAgeSeconds >= 180 && now.Sub(r.lastRotate) >= 90*time.Second {
			if alt := discovery.Alternate(r.p, r.lastDiscResult(), st.Endpoint, r.hasIPv6(now)); alt != "" && alt != st.Endpoint {
				if applied, err := r.tun.SetEndpoint(alt, 0); err == nil {
					r.event("已 %d 秒无握手，轮换端点到 %s", st.HandshakeAgeSeconds, applied)
					r.afterEndpointSwitch(applied)
					return
				}
			}
		}
	}
	r.checkRotationFallback(st, now)
}

// advanceSuspect 推进疑似故障：
//
//	阶段 1 宽限到期 → 先试候选端点；没有候选则软重建一次；
//	阶段 2 宽限到期 → 完整恢复（强制刷新公告板 + 整条重建）。
func (r *Runner) advanceSuspect(st tunnel.Status, now time.Time) {
	if r.suspectStage == 1 && now.After(r.suspectDeadline) {
		r.suspectStage = 2
		grace := time.Duration(r.probeCfg.SoftGrace) * time.Second
		if !r.netLastChange.IsZero() && now.Sub(r.netLastChange) < netSuspectWindow && grace > netSuspectGrace {
			grace = netSuspectGrace
		}
		r.suspectDeadline = now.Add(grace)
		r.event("持续 %ds 无回包，尝试切换端点/重建", int(grace.Seconds()))
		if r.tryAlternate(st.Endpoint, now) {
			return
		}
		r.event("没有其它候选端点，软重建隧道")
		_ = r.rebuildNow("隧道探针持续无回包，软重建", "suspect")
		return
	}
	if r.suspectStage == 2 && now.After(r.suspectDeadline) {
		r.event("重建 / 切端点后仍无回包，进入完整恢复")
		r.clearSuspect()
		r.lastRotate = now
		if r.p != nil && r.p.Discovery.Enabled {
			r.startDiscovery("manual", now)
		}
		r.tryAlternate(st.Endpoint, now)
		_ = r.rebuildNow("隧道探针持续无回包，完整恢复", "recover")
		return
	}
	// 疑似期间每 10s 重查公告板。
	if r.p != nil && r.p.Discovery.Enabled && now.Sub(r.lastTxtQuery) >= txtQueryMinGap && !r.discInFlight {
		r.startDiscovery("suspect", now)
	}
}

// tryAlternate 尝试切到另一个端点（公告板优先，再候选列表）。
func (r *Runner) tryAlternate(current string, now time.Time) bool {
	if r.tun == nil {
		return false
	}
	if r.p != nil && r.p.Discovery.Enabled && r.lastDiscOK() {
		if alt := discovery.Alternate(r.p, r.lastDiscResult(), current, r.hasIPv6(now)); alt != "" && alt != current {
			if applied, err := r.tun.SetEndpoint(alt, 0); err == nil {
				r.event("切换到公告板候选端点 %s（当前 %s 无回包）", applied, current)
				r.afterEndpointSwitch(applied)
				return true
			}
		}
	}
	for _, c := range r.candidates {
		if c == "" || c == current {
			continue
		}
		if applied, err := r.tun.SetEndpoint(c, 0); err == nil {
			r.event("切换到备用端点 %s（当前 %s 无回包）", applied, current)
			r.afterEndpointSwitch(applied)
			return true
		}
	}
	return false
}

// afterEndpointSwitch 端点切换后重置健康状态（等于一次「刚连接」）。
func (r *Runner) afterEndpointSwitch(endpoint string) {
	_ = endpoint
	now := r.now()
	r.lastTrafficAt = now
	r.activeForceUntil = now.Add(forceActiveDur)
	r.probeNextAt = now.Add(probeStartGrace)
	r.probeInFlight = false
	r.probeSeq++
	r.probeFailures = 0
	r.clearSuspect()
	r.probeEverSucceeded = false
	r.connectStart = now
	r.handshakeSeen = false
	r.rebuildWatchAt = time.Time{}
}

// checkRotationFallback 一直握手不上时依次尝试候选端点。
func (r *Runner) checkRotationFallback(st tunnel.Status, now time.Time) {
	if len(r.candidates) < 2 {
		return
	}
	if st.HandshakeAgeSeconds >= 0 && st.HandshakeAgeSeconds < 120 {
		return
	}
	if now.Sub(r.connectStart) < 15*time.Second {
		return
	}
	if now.Sub(r.lastProbe) < 12*time.Second {
		return
	}
	r.lastProbe = now
	r.candIdx = (r.candIdx + 1) % len(r.candidates)
	candidate := r.candidates[r.candIdx]
	if r.tun == nil {
		return
	}
	if applied, err := r.tun.SetEndpoint(candidate, 0); err == nil {
		r.event("端点回退 %d/%d → %s（上一个端点没握上手）", r.candIdx+1, len(r.candidates), applied)
		r.afterEndpointSwitch(applied)
	} else {
		r.event("切换端点失败: %v", err)
	}
}

// checkHandshake 观察握手状态变化：首次握手成功 / 握手丢失都记一条。
func (r *Runner) checkHandshake(st tunnel.Status, now time.Time) {
	if st.HandshakeAgeSeconds >= 0 {
		if !r.handshakeSeen {
			r.handshakeSeen = true
			r.event("✅ 握手成功（endpoint=%s，从建立到握手 %ds）", st.Endpoint, int(now.Sub(r.connectStart).Seconds()))
			// 握手成功：撤销「重建后无握手」看门狗。
			r.rebuildWatchAt = time.Time{}
			r.rebuildWatchAttempts = 0
		}
		return
	}
	if r.handshakeSeen {
		if now.Sub(r.lastLossLog) > 60*time.Second {
			r.lastLossLog = now
			r.event("⚠ 握手已丢失（当前 endpoint=%s），隧道可能已不可用", st.Endpoint)
		}
		r.handshakeSeen = false
		return
	}
	// 从来没握手成功：每 15 秒提示一次，方便用户看日志判断卡在哪。
	if now.Sub(r.connectStart) > 15*time.Second && now.Sub(r.lastNoHandshakeLog) > 15*time.Second {
		r.lastNoHandshakeLog = now
		r.event("… 仍未握手（已等 %ds，当前端点 %s，候选 %d/%d）",
			int(now.Sub(r.connectStart).Seconds()), st.Endpoint, r.candIdx+1, len(r.candidates))
	}
}

// checkV6 本机没有公网 IPv6 但当前是 v6 端点：直接切 v4，别死等。
func (r *Runner) checkV6(st tunnel.Status, now time.Time) {
	if st.Endpoint == "" || !discovery.EndpointIsIPv6(st.Endpoint) {
		return
	}
	if r.hasIPv6(now) {
		return
	}
	if !r.lastRotate.IsZero() && now.Sub(r.lastRotate) < 10*time.Second {
		return
	}
	if alt := r.firstUsableEndpoint(st.Endpoint, now); alt != "" && r.tun != nil {
		if applied, err := r.tun.SetEndpoint(alt, 0); err == nil {
			r.lastRotate = now
			r.event("当前端点是 IPv6（%s），但本机没有公网 IPv6，切换 v4 端点 %s", st.Endpoint, applied)
			r.afterEndpointSwitch(applied)
			return
		}
	}
	if now.Sub(r.lastV6WarnAt) > 30*time.Second {
		r.lastV6WarnAt = now
		r.event("当前只有 IPv6 端点，本机没有公网 IPv6，无法连接；请重新导出 v4 配置或换到有 IPv6 的网络")
	}
}

// hasIPv6 判断本机公网 IPv6 可用性（10 秒缓存）。
func (r *Runner) hasIPv6(now time.Time) bool {
	if r.v6CheckedAt.IsZero() || now.Sub(r.v6CheckedAt) > 10*time.Second {
		r.v6CheckedAt = now
		r.v6Usable = r.deps.hasIPv6()
	}
	return r.v6Usable
}

// firstUsableEndpoint 从候选里挑一个不是当前端点、且本机可用的端点。
func (r *Runner) firstUsableEndpoint(current string, now time.Time) string {
	hasV6 := r.hasIPv6(now)
	for _, c := range r.candidates {
		if c == "" || c == current {
			continue
		}
		if !hasV6 && discovery.EndpointIsIPv6(c) {
			continue
		}
		return c
	}
	return ""
}

// filterCandidates 过滤掉本机不可用的 v6 候选端点。
func (r *Runner) filterCandidates(cands []string, now time.Time) []string {
	hasV6 := r.hasIPv6(now)
	out := make([]string, 0, len(cands))
	for _, c := range cands {
		if c == "" {
			continue
		}
		if !hasV6 && discovery.EndpointIsIPv6(c) {
			continue
		}
		out = append(out, c)
	}
	return out
}

// currentEndpoint 返回当前生效端点。
func (r *Runner) currentEndpoint() string {
	if r.tun == nil {
		return ""
	}
	return r.tun.Status().Endpoint
}

// ------------------------------- 换网检测 / 重建 -------------------------------

// checkNetworkChange 每 tick 调用：物理网络签名变化 → 2s 防抖 → 整条重建。
//
// 规则（对齐 Android 2.4.2 / UOS 2.1.2）：
//   - 采集失败：跳过本轮；
//   - 没有默认路由：等待网络恢复，不重建；
//   - 首次记录基线不算换网；
//   - 连续抖动会重置 2s 计时，稳定后只重建一次；
//   - 两次重建间隔至少 10s；
//   - 重建失败 5s 后重试。
func (r *Runner) checkNetworkChange(now time.Time) {
	if r.deps.NetSignature == nil {
		return
	}
	sig, hasDefault, ok := r.deps.NetSignature()
	if !ok {
		return
	}
	r.netHasDefault = hasDefault
	if !hasDefault {
		if !r.netNoRouteLogged {
			r.netNoRouteLogged = true
			r.event("当前网络没有默认路由（未联网？），等网络恢复后再考虑重建")
		}
		return
	}
	r.netNoRouteLogged = false
	if !r.netSigReady {
		r.netSig = sig
		r.netSigReady = true
		if r.deps.NetSummary != nil {
			r.mu.Lock()
			r.status.Network.LastSummary = r.deps.NetSummary()
			r.mu.Unlock()
		}
		return
	}
	if sig != r.netSig {
		if r.netPendingAt.IsZero() || sig != r.netPendingSig {
			r.netPendingSig = sig
			r.netPendingAt = now
			r.event("检测到物理网络变化，等待稳定（2s 防抖）…")
		}
		// 新的一次换网优先：取消上次失败的重试
		r.netRetryAt = time.Time{}
		r.pendingRebuild = false
		if now.Sub(r.netPendingAt) < netDebounce-netDebounceSlack {
			return
		}
		if now.Sub(r.netLastRebuild) < netRebuildMinGap {
			return
		}
		oldSig := r.netSig
		r.netSig = sig
		r.netPendingAt = time.Time{}
		r.netPendingSig = ""
		r.netLastChange = now
		reason := "网络签名变化"
		if r.deps.NetSummary != nil {
			oldSum := r.currentNetSummary()
			_ = oldSum
			reason = "换网（" + r.deps.NetSummary() + "）"
		}
		r.event("检测到换网：%s，开始整条重建隧道", reason)
		_ = oldSig
		if err := r.rebuildNow(reason, "network"); err != nil {
			r.event("换网重建失败: %v（%d 秒后重试）", err, int(netRebuildRetry.Seconds()))
			r.pendingRebuild = true
			r.pendingRebuildReason = reason
			r.netRetryAt = now.Add(netRebuildRetry)
		}
		return
	}
	// 签名回到基线：取消待定重建。
	if !r.netPendingAt.IsZero() {
		r.netPendingAt = time.Time{}
		r.netPendingSig = ""
		r.event("网络抖动恢复，取消重建")
	}
}

func (r *Runner) currentNetSummary() string {
	if r.deps.NetSummary != nil {
		return r.deps.NetSummary()
	}
	return ""
}

// rebuildNow 整条重建隧道（换网 / 疑似故障 / 手动共用）。
func (r *Runner) rebuildNow(reason, cause string) error {
	if r.p == nil {
		return fmt.Errorf("没有可用的配置")
	}
	now := r.now()
	r.netLastRebuild = now
	r.mu.Lock()
	r.status.Connecting = true
	r.status.Network.RebuildCount++
	r.status.Network.LastRebuildUnix = now.Unix()
	r.status.Network.LastRebuildCause = cause
	r.status.LastError = ""
	r.mu.Unlock()
	r.event("整条重建隧道（%s，原因=%s）…", reason, cause)

	if r.tun != nil {
		if err := r.tun.Down(); err != nil {
			r.event("拆除旧隧道时出错（继续重建）: %v", err)
		}
		r.tun = nil
	}
	r.abortProbe()
	// 给 Wintun 适配器一点时间从系统里消失，否则同名适配器可能复用旧配置。
	delay := 200 * time.Millisecond
	if r.deps.RebuildDelay != 0 {
		delay = r.deps.RebuildDelay
	}
	time.Sleep(delay)

	nt, err := r.deps.Up(r.p)
	if err != nil {
		r.lastError = err.Error()
		r.mu.Lock()
		r.status.Connecting = false
		r.status.Connected = false
		r.status.LastError = err.Error()
		r.mu.Unlock()
		r.event("重建失败: %v", err)
		r.publish()
		return err
	}
	r.tun = nt
	r.resetAfterRebuild(r.now())
	// 「重建后 12s 无握手」看门狗只对换网类重建生效：
	// 手动 / 疑似故障 / 完整恢复触发的重建不自动连环重试（避免用户手动操作后反复拆建）。
	switch cause {
	case "network", "retry", "watchdog":
		r.rebuildWatchAt = r.now()
	default:
		r.rebuildWatchAt = time.Time{}
		r.rebuildWatchAttempts = 0
	}
	r.lastError = ""
	r.mu.Lock()
	r.status.Connecting = false
	r.status.Connected = true
	r.mu.Unlock()
	r.event("隧道已按当前网络重建完成（backend=%s，端点=%s）", nt.Kind(), r.currentEndpoint())
	r.publish()
	return nil
}

// resetAfterRebuild 重建成功后重置健康状态（新隧道 = 刚连接）。
func (r *Runner) resetAfterRebuild(now time.Time) {
	r.abortProbe()
	r.connectStart = now
	r.probeCfg = r.p.Probe
	r.probeFailures = 0
	r.probeEverSucceeded = false
	r.probeNextAt = now.Add(probeStartGrace)
	r.probeMode = ""
	r.lastProbeReply = time.Time{}
	r.clearSuspect()
	r.lastTxtQuery = time.Time{}
	r.handshakeSeen = false
	r.lastNoHandshakeLog = time.Time{}
	r.lastLossLog = time.Time{}
	r.lastTrafficAt = now
	r.activeForceUntil = now.Add(forceActiveDur)
	r.lastRxBytes, r.lastTxBytes = 0, 0
	r.lastRotate = time.Time{}
	r.lastProbe = time.Time{}
	r.lastV6WarnAt = time.Time{}
	r.v6CheckedAt = time.Time{}
	r.candidates = r.filterCandidates(r.p.CandidateEndpoints(), now)
	r.candIdx = 0
	// 换网后以新网络为基线，避免重建期间再抖一下被误判成第二次换网。
	r.captureNetBaseline(now)
	r.netPendingAt = time.Time{}
	r.pendingRebuild = false
	r.netRetryAt = time.Time{}
}

// checkRebuildWatchdog 重建后 12s 无握手则自动再重建（最多 2 次）。
func (r *Runner) checkRebuildWatchdog(st tunnel.Status, now time.Time) {
	if r.rebuildWatchAt.IsZero() {
		return
	}
	if st.LatestHandshakeUnix > 0 && st.LatestHandshakeUnix >= r.rebuildWatchAt.Unix() {
		r.rebuildWatchAt = time.Time{}
		r.rebuildWatchAttempts = 0
		return
	}
	if now.Sub(r.rebuildWatchAt) < rebuildNoHandshake {
		return
	}
	if r.rebuildWatchAttempts >= rebuildMaxRetries {
		r.rebuildWatchAt = time.Time{}
		r.event("重建后仍无握手（已自动重试 %d 次），停止自动重建；可点「强制重建」或检查网关", rebuildMaxRetries)
		return
	}
	r.rebuildWatchAttempts++
	attempt := r.rebuildWatchAttempts
	r.event("重建后 %ds 仍无握手，自动再重建（第 %d/%d 次）", int(rebuildNoHandshake.Seconds()), attempt, rebuildMaxRetries)
	if err := r.rebuildNow(fmt.Sprintf("重建后无握手（第 %d 次）", attempt), "watchdog"); err != nil {
		r.rebuildWatchAt = now
	}
}

// abortProbe 作废在途 / 滞留的探针结果。
func (r *Runner) abortProbe() {
	r.probeSeq++
	r.probeInFlight = false
	for {
		select {
		case <-r.probeCh:
		default:
			return
		}
	}
}

// ------------------------------- 公告板 -------------------------------

// maybeFetchDiscovery 按需触发公告板查询（健康时基本不查）。
func (r *Runner) maybeFetchDiscovery(now time.Time) {
	if r.p == nil || !r.p.Discovery.Enabled || r.discInFlight {
		return
	}
	if now.Before(r.discNextAt) {
		return
	}
	if r.suspectStage == 0 && r.discEverFetched {
		return // 健康且已经查过一次：不再周期轮询
	}
	r.startDiscovery("initial", now)
}

// startDiscovery 启动一次异步公告板查询。
func (r *Runner) startDiscovery(purpose string, now time.Time) {
	if r.p == nil || !r.p.Discovery.Enabled || r.discInFlight {
		return
	}
	if purpose == "suspect" && now.Sub(r.lastTxtQuery) < txtQueryMinGap {
		return
	}
	if purpose == "suspect" {
		r.lastTxtQuery = now
	}
	r.discInFlight = true
	r.discPurpose = purpose
	if r.deps.Discover == nil {
		r.discInFlight = false
		return
	}
	prof := r.p
	r.mu.Lock()
	r.status.Discovery.Fetching = true
	r.mu.Unlock()
	go func() {
		res := r.deps.Discover(prof)
		r.discCh <- discResult{res: res, purpose: purpose}
	}()
}

// onDiscoveryResult 处理公告板查询结果。
func (r *Runner) onDiscoveryResult(dr discResult, now time.Time) {
	r.discInFlight = false
	r.discEverFetched = true
	r.mu.Lock()
	r.status.Discovery.Fetching = false
	r.mu.Unlock()
	if r.p == nil || !r.p.Discovery.Enabled {
		return
	}
	res := dr.res
	r.setLastDisc(res)
	if res.Error != "" {
		r.event("端点发现失败: %s", res.Error)
		if dr.purpose == "suspect" {
			r.event("公告板查询失败，继续快探/重建")
		}
		return
	}
	r.event("端点发现 OK: v4=%q v6=%q ts=%s（来源 %s）", res.V4, res.V6, res.TS, res.Source)
	if !r.p.Discovery.AutoFollow {
		return
	}
	candidate := discovery.Choose(r.p, res, r.hasIPv6(now))
	current := r.currentEndpoint()
	if candidate != "" && candidate != current && r.tun != nil {
		applied, err := r.tun.SetEndpoint(candidate, 0)
		if err == nil {
			r.event("端点已热换（公告板）: %s → %s", current, applied)
			r.mu.Lock()
			r.status.Discovery.LastChangeUnix = now.Unix()
			r.mu.Unlock()
			r.afterEndpointSwitch(applied)
			if dr.purpose == "suspect" {
				r.clearSuspect()
				r.event("公告板端点已变并热切换，等待握手验证")
			}
			return
		}
		r.event("热换端点失败: %v", err)
		return
	}
	if dr.purpose == "suspect" {
		if candidate != "" && candidate == current {
			r.event("公告板端点未变，继续快探 %ds（%ds 内恢复则不重建）",
				r.probeCfg.RecoveryInterval, r.probeCfg.SoftGrace)
		}
	}
}

// setLastDisc 记录最近一次公告板结果。
func (r *Runner) setLastDisc(res discovery.Result) {
	r.lastDisc = res
	r.mu.Lock()
	d := &r.status.Discovery
	d.V4, d.V6, d.TS, d.Source = res.V4, res.V6, res.TS, res.Source
	if res.Error != "" {
		d.LastErr = res.Error
	} else {
		d.LastErr = ""
		d.LastOKUnix = r.deps.now().Unix()
	}
	r.mu.Unlock()
	if res.V4 != "" || res.V6 != "" {
		r.addCandidate(res.V4, r.deps.now())
		r.addCandidate(res.V6, r.deps.now())
	}
}

// addCandidate 把发现到的端点并入候选列表（去重；本机没 IPv6 时不收 v6）。
func (r *Runner) addCandidate(endpoint string, now time.Time) {
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" {
		return
	}
	if discovery.EndpointIsIPv6(endpoint) && !r.hasIPv6(now) {
		return
	}
	for _, c := range r.candidates {
		if c == endpoint {
			return
		}
	}
	r.candidates = append(r.candidates, endpoint)
}

// lastDisc 字段与访问器（放显式字段避免与方法名冲突）。
var _ = struct{}{}

func (r *Runner) lastDiscOK() bool {
	return r.lastDisc.Error == "" && (r.lastDisc.V4 != "" || r.lastDisc.V6 != "")
}

func (r *Runner) lastDiscResult() discovery.Result { return r.lastDisc }

// ------------------------------- 状态汇总 -------------------------------

func (r *Runner) probeStatusLocked() ProbeStatus {
	ps := ProbeStatus{Enabled: r.probeCfg.Enabled, Failures: r.probeFailures}
	if !r.probeCfg.Enabled {
		ps.State = "off"
		return ps
	}
	ps.State = r.probeMode
	if ps.State == "" {
		ps.State = "active"
	}
	ps.IntervalSeconds = r.currentProbeInterval(r.deps.now())
	if !r.lastProbeReply.IsZero() {
		ps.LastReplyUnix = r.lastProbeReply.Unix()
	}
	if r.suspectStage > 0 {
		ps.State = "suspect"
		ps.Note = fmt.Sprintf("疑似故障：查公告板/快探中（%d 次无回包，第 %d 阶段）", r.probeFailures, r.suspectStage)
	}
	return ps
}

func (r *Runner) discoveryStatusLocked() DiscoveryStatus {
	ds := r.status.Discovery
	ds.Enabled = r.p != nil && r.p.Discovery.Enabled
	ds.AutoFollow = r.p != nil && r.p.Discovery.AutoFollow
	ds.Fetching = r.discInFlight
	ds.Record = ""
	ds.Preferred = ""
	if r.p != nil {
		ds.Record = r.p.Discovery.Record
		ds.Preferred = r.p.Discovery.Preferred
	}
	return ds
}

func (r *Runner) networkStatusLocked() NetworkStatus {
	n := r.status.Network
	n.HasDefault = r.netHasDefault
	n.LastChangeUnix = unixOrZero(r.netLastChange)
	n.PendingRebuild = !r.netPendingAt.IsZero()
	n.LastRebuildUnix = unixOrZero(r.netLastRebuild)
	n.RetryCount = 0
	return n
}

// unixOrZero 把零值时间转成 0，避免界面显示 1754 年。
func unixOrZero(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

// SetSelfProxyNote 由 app 层更新代理出口状态文字（界面显示用）。
func (r *Runner) SetSelfProxyNote(note string) {
	r.mu.Lock()
	r.status.SelfProxyNote = note
	r.mu.Unlock()
}

// fail 记录失败并发布。
func (r *Runner) fail(msg string) {
	r.lastError = msg
	r.event("%s", msg)
	r.publish()
}
