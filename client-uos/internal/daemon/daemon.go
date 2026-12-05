// Package daemon 是隧道建立后的常驻循环：
//
//	每 2 秒写一次状态文件（给 GUI 读）、跑隧道内 UDP 探针（活跃/空闲两档）；
//	每 2 秒检查一次物理网络签名（默认路由 + 全局接口地址），换网后整条重建隧道
//	（2.1.2 对齐 Android 2.4.2：2s 防抖 + 10s 最小间隔 + 失败 5s 重试）；
//	任意一次探针没回包 → 先查 DNS TXT 公告板：端点变了立即热换，没变继续快探；
//	宽限期后才尝试重建/轮换端点（2.3.6 与 Android 客户端一致的软恢复策略）；
//	同时在 /run/homing/control.sock 上提供服务（用户态后端只能由本进程操作，
//	手动「强制重建」也走这里，由主循环执行以避免与探针/状态机并发）。
//
// 日志原则：所有关键动作都同时 log.Printf 到 /var/log/homing/homing.log 和
// status.json 的 events（GUI 直接显示），这样“连上了但没网”这类问题一眼能看出卡在哪。
package daemon

import (
	"encoding/binary"
	"fmt"
	"log"
	"math/rand"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"homing/client/internal/discovery"
	"homing/client/internal/profile"
	"homing/client/internal/tunnel"
)

const maxEvents = 80

// 与 Android 2.3.6 对齐的常量
const (
	trafficActiveBytes = 1024             // 2s 内 ≥1KB 才算「有流量」（忽略 keepalive/探针自身）
	forceActiveDur     = 60 * time.Second // 刚连接/切网/重建后强制活跃档
	txtQueryMinGap     = 10 * time.Second // 疑似故障时公告板查询节流
	probeStartGrace    = 10 * time.Second // 刚连接/刚重建不判故障
)

// 2.1.2 换网自动重建（对齐 Android 2.4.2）：
const (
	netDebounce      = 2 * time.Second        // 换网时网络会连续抖动：签名稳定 2s 后才重建
	netRebuildMinGap = 10 * time.Second       // 两次整条重建的最小间隔，避免风暴
	netRebuildRetry  = 5 * time.Second        // 重建失败后 5s 重试，直到成功或再次换网
	netDebounceSlack = 250 * time.Millisecond // 检测 tick 与防抖窗口同为 2s，留一点调度余量
)

// Runner 守护进程状态。
type Runner struct {
	Tunnel      *tunnel.Tunnel
	Profile     *profile.Profile
	ProfileName string

	disc       tunnel.DiscoveryStatus
	lastDisc   discovery.Result
	lastRotate time.Time

	candidates   []string  // 端点候选（profile 主端点 + 备用 + 发现到的）
	candIdx      int       // 当前尝试到第几个
	connectStart time.Time // 建隧道时刻（判断“多久还没握手”）
	lastProbe    time.Time // 上次切换端点的时刻

	events             []string // 最近的关键事件（给 GUI 看）
	handshakeSeen      bool     // 这次连接是否成功握手过
	lastNoHandshakeLog time.Time
	lastLossLog        time.Time

	// 本机 IPv6 可用性（10 秒缓存）：没有公网 IPv6 时跳过 v6 端点，
	// 否则会一直拿 v6 端点去连、公告板又显示“端点没变”，表现为一直等待。
	v6CheckedAt  time.Time
	v6Usable     bool
	lastV6WarnAt time.Time

	// ---- 2.3.6 探针节流 / 疑似故障（只在主循环里读写） ----
	probeCfg           profile.Probe
	probeCh            chan probeResult
	probeSeq           uint64 // 探针代次：重建后作废旧网络上的在途结果
	probeInFlight      bool
	probeNextAt        time.Time
	probeMode          string // active | idle | suspect
	probeFailures      int
	probeEverSucceeded bool
	lastProbeReply     time.Time
	lastTrafficAt      time.Time
	lastRxBytes        int64
	lastTxBytes        int64
	activeForceUntil   time.Time
	suspectStage       int // 0=健康 1=只探不重建 2=软重建后再探
	suspectAt          time.Time
	suspectDeadline    time.Time
	lastTxtQuery       time.Time
	recovering         bool

	// ---- 2.1.2 换网检测 / 整条重建（只在主循环里读写） ----
	opts tunnel.Options // 重建时沿用首次建隧道的后端选择（用户态/内核保持一致）

	netRouteSig      string    // 已生效基线的默认路由签名（已剔除隧道接口与易变字段）
	netAddrSig       string    // 已生效基线的全局地址签名
	netSigReady      bool      // 是否已记录基线（首次记录不算换网）
	netPendingRoute  string    // 防抖中的新默认路由签名
	netPendingAddr   string    // 防抖中的新地址签名
	netPendingAt     time.Time // 首次发现变化的时刻；连续变化会重置
	netLastRebuild   time.Time // 上次开始重建的时刻（最小间隔用）
	netRetryAt       time.Time // 重建失败后的下次重试时刻（零值=没有待重试）
	netNoRouteLogged bool      // 「当前没有默认路由」是否已记过日志

	// 手动「强制重建」：控制 socket 收到请求后投递给主循环执行，
	// 避免与探针/健康检查并发改共享状态。缓冲 4 个，防止 socket 线程卡住。
	rebuildCh chan rebuildRequest

	// 保护 Tunnel 指针替换：控制 socket 的回调在独立 goroutine 里读 Tunnel，
	// 主循环重建时会整体替换它（用户态后端的旧设备已关闭）。
	tunnelMu sync.Mutex

	// 单元测试注入点（生产代码保持 nil：用真实 ip 命令 / 真实重建）。
	networkSigFn func() (routeSig, addrSig string, hasDefault, ok bool)
	rebuildFn    func(reason string) error
}

// probeResult 一次探针结果；seq 用来丢弃重建前旧隧道上的在途结果。
type probeResult struct {
	ok  bool
	seq uint64
}

// rebuildRequest 一次手动强制重建请求（控制 socket -> 主循环）。
type rebuildRequest struct {
	reason string
	done   chan error
}

// Run 进入常驻循环（前台运行，由 up --daemon 的父进程 fork 出来）。
// opts 与首次建隧道时一致：重建时沿用同样的后端选择（用户态/内核），
// 否则用户态设备无法在同进程内重建、或内核模块缺失时重建失败。
func Run(t *tunnel.Tunnel, p *profile.Profile, profileName string, opts tunnel.Options) error {
	now := time.Now()
	r := &Runner{
		Tunnel:      t,
		Profile:     p,
		ProfileName: profileName,
		opts:        opts,
		disc: tunnel.DiscoveryStatus{
			Enabled:    p.Discovery.Enabled,
			Record:     p.Discovery.Record,
			AutoFollow: p.Discovery.AutoFollow,
		},
		probeCfg:         p.Probe,
		probeCh:          make(chan probeResult, 4),
		rebuildCh:        make(chan rebuildRequest, 4),
		lastTrafficAt:    now,
		activeForceUntil: now.Add(forceActiveDur),
	}
	if !r.probeCfg.Enabled {
		r.event("隧道探针已关闭（退回握手 180s 判定）")
	} else {
		r.event("健康探针：活跃 %ds / 空闲 %ds（空闲判定 %ds，%d 次无回包即确认，超时 %dms）",
			r.probeCfg.Interval, r.probeCfg.IdleInterval, r.probeCfg.IdleAfter,
			r.probeCfg.Failures, r.probeCfg.TimeoutMs)
	}
	// TXT 查询用 SO_MARK 绕开隧道策略路由（否则隧道没通时 DNS 也查不到，形成死循环）
	discovery.Mark = tunnel.Table
	r.candidates = p.CandidateEndpoints()
	if !r.hasLocalIPv6(now) {
		kept := r.candidates[:0]
		skipped := 0
		for _, ep := range r.candidates {
			if discovery.EndpointIsIPv6(ep) {
				skipped++
				continue
			}
			kept = append(kept, ep)
		}
		r.candidates = kept
		if skipped > 0 {
			r.event("本机没有可用的公网 IPv6：跳过 %d 个 v6 候选端点，只用 v4", skipped)
		} else {
			r.event("本机没有可用的公网 IPv6：只会使用 v4 端点")
		}
	}
	r.connectStart = now
	if err := tunnel.EnsureRunDir(); err != nil {
		return err
	}
	_ = os.WriteFile(tunnel.PidPath, []byte(strconv.Itoa(os.Getpid())), 0o644)
	r.event("守护进程启动 pid=%d profile=%q iface=%s 后端=%s", os.Getpid(), profileName, tunnel.Iface, t.Kind)
	r.event("端点候选(%d): %s", len(r.candidates), strings.Join(r.candidates, " → "))
	if p.Discovery.Enabled {
		r.event("端点自动发现: 记录=%s 自动跟随=%v 间隔=%ds（健康时不轮询）",
			p.Discovery.Record, p.Discovery.AutoFollow, p.Discovery.Interval)
	}

	// 先把“已连接”状态写出去，GUI 才能立刻看到
	r.writeStatus()

	// 控制 socket：热换端点 / 查状态 / 手动强制重建（用户态后端必须走这里）
	listener, err := ServeControl(
		func() *tunnel.Status { return r.snapshot() },
		func(endpoint string, peerIndex int) (string, error) {
			tun := r.currentTunnel()
			if tun == nil {
				return "", fmt.Errorf("隧道未运行")
			}
			applied, err := tun.SetEndpoint(endpoint, peerIndex)
			if err == nil {
				r.event("手动热换端点 → %s", applied)
				r.afterEndpointSwitch(applied)
			}
			return applied, err
		},
		func(reason string) error { return r.requestRebuild(reason) },
		t.Kind,
	)
	if err != nil {
		r.event("控制 socket 启动失败（热换端点会不可用）: %v", err)
	} else {
		defer func() {
			_ = listener.Close()
			_ = os.Remove(tunnel.ControlSock)
		}()
	}

	// 首次端点发现（阻塞最多 8 秒，失败不影响隧道）
	if p.Discovery.Enabled {
		r.refreshDiscovery(true)
	}

	// 配置/公告板把 v6 端点排在最前，但本机没有公网 IPv6：立即切到 v4 候选，
	// 否则隧道会一直“等握手”，探针也永远拿不到第一次成功。
	if !r.hasLocalIPv6(time.Now()) {
		if cur := r.currentEndpoint(); discovery.EndpointIsIPv6(cur) {
			if alt := r.firstUsableEndpoint(cur, time.Now()); alt != "" {
				if applied, err := r.Tunnel.SetEndpoint(alt, 0); err == nil {
					r.event("当前端点是 IPv6（%s），但本机没有可用的公网 IPv6，已立即切换 v4 端点 %s", cur, applied)
					r.afterEndpointSwitch(applied)
				} else {
					r.event("切换到 v4 端点 %s 失败: %v", alt, err)
				}
			} else if time.Since(r.lastV6WarnAt) > 30*time.Second {
				r.lastV6WarnAt = time.Now()
				r.event("当前端点是 IPv6（%s），但本机没有公网 IPv6，配置里也没有 v4 候选；请重新导出 v4 配置或换到有 IPv6 的网络", cur)
			}
		}
	}

	statusTicker := time.NewTicker(2 * time.Second)
	defer statusTicker.Stop()

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)

	for {
		select {
		case s := <-sigCh:
			r.event("收到信号 %v，拆隧道退出", s)
			return r.shutdown()
		case res := <-r.probeCh:
			r.onProbeResult(res, time.Now())
			r.writeStatus()
		case req := <-r.rebuildCh:
			req.done <- r.performRebuild(req.reason)
		case <-statusTicker.C:
			now := time.Now()
			// 换网检测/整条重建必须放在最前面：重建期间接口会短暂消失，
			// 重建失败时接口也可能暂时不存在（等 5s 重试），不能误判成「被外部拆除」退出。
			r.checkNetworkChange(now)
			if !tunnel.KernelInterfaceExists() {
				if r.netRetryAt.IsZero() {
					r.event("接口 %s 已不存在（被外部拆除？），退出", tunnel.Iface)
					return r.shutdown()
				}
				r.writeStatus()
				continue
			}
			st := r.snapshot()
			r.updateTraffic(st, now)
			r.updateProbeMode(now)
			r.scheduleProbe(now)
			r.checkHandshake()
			r.checkHealth(st, now)
			r.writeStatus()
		}
	}
}

// event 记录一条关键事件：既写日志文件，也进 status.json 给 GUI 显示。
func (r *Runner) event(format string, args ...interface{}) {
	msg := fmt.Sprintf(format, args...)
	log.Printf("%s", msg)
	r.events = append(r.events, time.Now().Format("15:04:05")+" "+msg)
	if len(r.events) > maxEvents {
		r.events = r.events[len(r.events)-maxEvents:]
	}
}

func (r *Runner) shutdown() error {
	r.event("正在拆除隧道（接口 / 策略路由 / DNS）...")
	err := r.Tunnel.Down()
	_ = os.Remove(tunnel.PidPath)
	_ = os.Remove(tunnel.StatusPath)
	_ = os.Remove(tunnel.ControlSock)
	if err != nil {
		r.event("拆除完成，但有错误: %v", err)
	} else {
		r.event("已断开并清理完成")
	}
	return err
}

// snapshot 返回带探针信息的运行状态（控制 socket 与状态文件共用）。
func (r *Runner) snapshot() *tunnel.Status {
	tun := r.currentTunnel()
	st := tun.Snapshot(r.ProfileName, r.disc)
	st.Probe = r.probeStatus()
	return st
}

// currentTunnel 取当前隧道实例（控制 socket 的回调在独立 goroutine 里读，
// 主循环重建时会整体替换指针，这里用锁保护）。
func (r *Runner) currentTunnel() *tunnel.Tunnel {
	r.tunnelMu.Lock()
	defer r.tunnelMu.Unlock()
	return r.Tunnel
}

// setTunnel 替换当前隧道实例（仅在主循环里调用）。
func (r *Runner) setTunnel(t *tunnel.Tunnel) {
	r.tunnelMu.Lock()
	r.Tunnel = t
	r.tunnelMu.Unlock()
}

func (r *Runner) writeStatus() {
	st := r.snapshot()
	st.Events = r.events
	if err := tunnel.WriteStatus(st); err != nil {
		log.Printf("写状态文件失败: %v", err)
	}
}

// ---------------- 探针节流 ----------------

func (r *Runner) probeStatus() tunnel.ProbeStatus {
	ps := tunnel.ProbeStatus{Enabled: r.probeCfg.Enabled, Failures: r.probeFailures}
	if !r.probeCfg.Enabled {
		ps.State = "off"
		return ps
	}
	ps.State = r.probeMode
	if ps.State == "" {
		ps.State = "active"
	}
	ps.IntervalSeconds = r.currentProbeInterval(time.Now())
	if !r.lastProbeReply.IsZero() {
		ps.LastReplyUnix = r.lastProbeReply.Unix()
	}
	if r.suspectStage > 0 {
		ps.State = "suspect"
		ps.Note = fmt.Sprintf("疑似故障：查公告板/快探中（%d 次无回包）", r.probeFailures)
	}
	return ps
}

func (r *Runner) updateTraffic(st *tunnel.Status, now time.Time) {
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
			r.probeNextAt = now // 用户开始用：立即补探
		}
	case "idle":
		r.event("探针切到空闲档（每 %ds）", r.probeCfg.IdleInterval)
	case "suspect":
		r.event("探针进入疑似故障快探（每 %ds）", r.probeCfg.RecoveryInterval)
	}
}

func (r *Runner) scheduleProbe(now time.Time) {
	if !r.probeCfg.Enabled || r.probeInFlight {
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
	go func() {
		ok := r.probeOnce()
		// 阻塞发送（带缓冲）以保证 probeInFlight 一定会被主循环复位；
		// 之前用 default 丢弃结果会导致 probeInFlight 永远为 true、探针停摆。
		// 重建时主循环会 abortProbe（递增 seq + 清空滞留结果），旧结果按 seq 丢弃。
		r.probeCh <- probeResult{ok: ok, seq: seq}
	}()
}

func (r *Runner) probeOnce() bool {
	addr := net.JoinHostPort(r.probeCfg.Host, strconv.Itoa(r.probeCfg.Port))
	conn, err := net.DialTimeout("udp", addr, time.Duration(r.probeCfg.TimeoutMs)*time.Millisecond)
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(time.Duration(r.probeCfg.TimeoutMs) * time.Millisecond))
	var payload [8]byte
	binary.LittleEndian.PutUint64(payload[:], uint64(time.Now().UnixNano())^rand.Uint64())
	if _, err := conn.Write(payload[:]); err != nil {
		return false
	}
	var buf [64]byte
	if _, err := conn.Read(buf[:]); err != nil {
		return false
	}
	return true
}

func (r *Runner) onProbeResult(res probeResult, now time.Time) {
	if res.seq != r.probeSeq {
		return // 重建/手动切换前发出的旧探针结果，不代表当前隧道，直接丢弃
	}
	r.probeInFlight = false
	ok := res.ok
	if ok {
		r.lastProbeReply = now
		if !r.probeEverSucceeded {
			r.probeEverSucceeded = true
			r.event("隧道探针已连通（%s:%d）", r.probeCfg.Host, r.probeCfg.Port)
		}
		r.probeFailures = 0
		if r.suspectStage > 0 {
			r.clearSuspect()
			r.event("探针已恢复，清除疑似故障状态（未重建）")
		}
		return
	}
	r.probeFailures++
	if !r.probeEverSucceeded {
		// 网关没有探针回显（旧版）：不回退，靠握手 180s 判定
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

func (r *Runner) enterSuspect(now time.Time) {
	r.suspectStage = 1
	r.suspectAt = now
	r.suspectDeadline = now.Add(time.Duration(r.probeCfg.SoftGrace) * time.Second)
	mode := "活跃"
	if r.isIdle(now) {
		mode = "空闲"
	}
	r.event("隧道探针无回包（%s档），查公告板确认端点是否变化", mode)
	r.queryDiscoveryForSuspect(now)
}

func (r *Runner) clearSuspect() {
	r.suspectStage = 0
	r.suspectAt = time.Time{}
	r.suspectDeadline = time.Time{}
	r.recovering = false
}

// checkHealth 2.3.6：探针优先；探针不可用时退回握手 180s + 候选轮换。
func (r *Runner) checkHealth(st *tunnel.Status, now time.Time) {
	// 本机没有公网 IPv6、当前却是 v6 端点：不要死等握手/公告板“端点没变”，直接切 v4。
	if !r.hasLocalIPv6(now) && discovery.EndpointIsIPv6(st.Endpoint) {
		if now.Sub(r.lastRotate) >= 10*time.Second {
			if alt := r.firstUsableEndpoint(st.Endpoint, now); alt != "" {
				applied, err := r.Tunnel.SetEndpoint(alt, 0)
				if err == nil {
					r.event("当前端点是 IPv6（%s），但本机没有公网 IPv6，切换 v4 端点 %s", st.Endpoint, applied)
					r.afterEndpointSwitch(applied)
					return
				}
				r.event("切换到 v4 端点 %s 失败: %v", alt, err)
			} else if now.Sub(r.lastV6WarnAt) > 30*time.Second {
				r.lastV6WarnAt = now
				r.event("当前只有 IPv6 端点，本机没有公网 IPv6，无法连接；请重新导出 v4 配置或换到有 IPv6 的网络")
			}
		}
	}
	if r.probeCfg.Enabled && r.probeEverSucceeded {
		if r.suspectStage > 0 {
			r.advanceSuspect(st, now)
		}
		return
	}
	// 旧网关/探针关闭：沿用握手 180s + 候选轮换逻辑
	if r.Profile.Discovery.Enabled && r.lastDisc.Error == "" {
		if st.Running && st.HandshakeAgeSeconds >= 180 && time.Since(r.lastRotate) >= 90*time.Second {
			alt := discovery.Alternate(r.Profile, r.lastDisc, st.Endpoint)
			if alt != "" && alt != st.Endpoint {
				applied, err := r.Tunnel.SetEndpoint(alt, 0)
				if err == nil {
					r.lastRotate = now
					r.disc.LastChangeUnix = now.Unix()
					r.event("已 %d 秒无握手，轮换端点到 %s", st.HandshakeAgeSeconds, applied)
					r.afterEndpointSwitch(applied)
					return
				}
				r.event("轮换端点失败: %v", err)
			}
		}
	}
	// 没有公告板/探针时，仍在「一直没握手」时依次尝试候选端点（家里外网两套端点都能用）
	r.checkRotationFallback(st)
}

// checkRotationFallback 一直握手不上时依次尝试候选端点（原 checkRotation 逻辑）。
func (r *Runner) checkRotationFallback(st *tunnel.Status) {
	if len(r.candidates) < 2 {
		if !r.hasLocalIPv6(time.Now()) && discovery.EndpointIsIPv6(st.Endpoint) &&
			time.Since(r.lastV6WarnAt) > 30*time.Second {
			r.lastV6WarnAt = time.Now()
			r.event("当前配置只有 IPv6 端点，本机没有公网 IPv6，无法连接；请重新导出 v4 配置或换到有 IPv6 的网络")
		}
		return
	}
	if st.HandshakeAgeSeconds >= 0 && st.HandshakeAgeSeconds < 120 {
		return // 最近 2 分钟内握手过，不用折腾
	}
	if time.Since(r.connectStart) < 15*time.Second {
		return // 刚连上，给它一点时间
	}
	if time.Since(r.lastProbe) < 12*time.Second {
		return
	}
	r.lastProbe = time.Now()
	r.candIdx = (r.candIdx + 1) % len(r.candidates)
	candidate := r.candidates[r.candIdx]
	if applied, err := r.Tunnel.SetEndpoint(candidate, 0); err == nil {
		r.event("端点回退 %d/%d → %s（上一个端点没握上手）", r.candIdx+1, len(r.candidates), applied)
		r.afterEndpointSwitch(applied)
	} else {
		r.event("切换端点失败: %v", err)
	}
}

// advanceSuspect 推进疑似故障：宽限到期后软重建/切候选，再到期进入完整恢复。
func (r *Runner) advanceSuspect(st *tunnel.Status, now time.Time) {
	if r.suspectStage == 1 && now.After(r.suspectDeadline) {
		r.suspectStage = 2
		r.suspectDeadline = now.Add(time.Duration(r.probeCfg.SoftGrace) * time.Second)
		r.recovering = true
		r.event("持续 %ds 无回包，尝试重建/切换端点", r.probeCfg.SoftGrace)
		// 软重建：优先换一个不同的候选端点（家里 LAN / v6 / 备用端点）
		if r.tryAlternate(st.Endpoint, now) {
			return
		}
		r.event("没有其他候选端点，继续快探（%ds 后再进入完整恢复）", r.probeCfg.SoftGrace)
		return
	}
	if r.suspectStage == 2 && now.After(r.suspectDeadline) {
		r.event("重建后仍无回包，进入完整恢复")
		r.clearSuspect()
		r.lastRotate = now
		if r.Profile.Discovery.Enabled {
			r.refreshDiscovery(false)
		}
		r.tryAlternate(st.Endpoint, now)
		return
	}
	// 恢复期间端点可能刚好变化：每 10s 重查公告板
	if now.Sub(r.lastTxtQuery) >= txtQueryMinGap {
		r.queryDiscoveryForSuspect(now)
	}
}

func (r *Runner) tryAlternate(current string, now time.Time) bool {
	// 先试公告板里的另一个协议端点，再试候选列表里的其它端点
	if r.Profile.Discovery.Enabled {
		alt := discovery.Alternate(r.Profile, r.lastDisc, current)
		if alt != "" && alt != current {
			applied, err := r.Tunnel.SetEndpoint(alt, 0)
			if err == nil {
				r.lastRotate = now
				r.disc.LastChangeUnix = now.Unix()
				r.event("切换到候选端点 %s（当前 %s 无回包）", applied, current)
				r.afterEndpointSwitch(applied)
				return true
			}
			r.event("切换候选端点失败: %v", err)
		}
	}
	for _, c := range r.candidates {
		if c == "" || c == current {
			continue
		}
		if applied, err := r.Tunnel.SetEndpoint(c, 0); err == nil {
			r.lastRotate = now
			r.disc.LastChangeUnix = now.Unix()
			r.event("切换到备用端点 %s（当前 %s 无回包）", applied, current)
			r.afterEndpointSwitch(applied)
			return true
		}
	}
	return false
}

func (r *Runner) afterEndpointSwitch(endpoint string) {
	_ = endpoint // 端点已写入状态文件，这里只负责重置健康状态
	r.lastTrafficAt = time.Now()
	r.activeForceUntil = time.Now().Add(forceActiveDur)
	r.probeNextAt = time.Now().Add(probeStartGrace)
	r.probeInFlight = false
	r.suspectStage = 0
	r.suspectAt = time.Time{}
	r.suspectDeadline = time.Time{}
	r.probeFailures = 0
	r.probeEverSucceeded = false
	r.connectStart = time.Now()
	r.handshakeSeen = false
}

// ---------------- 2.1.2 换网检测 / 整条重建（对齐 Android 2.4.2） ----------------

// networkSignature 采集「物理网络」签名：
//
//	ip -o route show default      （默认路由：换 Wi-Fi/换网线/换网关时变化）
//	ip -o addr show scope global  （全局接口地址：换网段/DHCP 换地址时变化）
//
// 必须剔除隧道接口 homing0：隧道自己建/拆接口、加策略路由会改这两条输出，
// 不剔除就等于「自己改网络 → 自己判定换网 → 又重建」的死循环。
// 返回 ok=false 表示 ip 命令临时不可用，本轮跳过（不能当成「没网」）。
func networkSignature() (routeSig, addrSig string, hasDefault, ok bool) {
	routeOut, err := ipOutput("-o", "route", "show", "default")
	if err != nil {
		return "", "", false, false
	}
	addrOut, err := ipOutput("-o", "addr", "show", "scope", "global")
	if err != nil {
		return "", "", false, false
	}
	routeSig, addrSig, hasDefault = signatureFromOutputs(routeOut, addrOut)
	return routeSig, addrSig, hasDefault, true
}

// signatureFromOutputs 把 ip 命令输出整理成可比较的签名（抽出来方便单元测试）。
func signatureFromOutputs(routeOut, addrOut string) (routeSig, addrSig string, hasDefault bool) {
	routeSig = normalizeIPLines(routeOut, tunnel.Iface)
	addrSig = normalizeIPLines(addrOut, tunnel.Iface)
	return routeSig, addrSig, routeSig != ""
}

// ipOutput 执行 ip 命令并返回 stdout。
func ipOutput(args ...string) (string, error) {
	out, err := exec.Command("ip", args...).Output()
	return string(out), err
}

// networkSignature 是真实采集的包装；单元测试可通过 networkSigFn 替换。
func (r *Runner) networkSignature() (routeSig, addrSig string, hasDefault, ok bool) {
	if r.networkSigFn != nil {
		return r.networkSigFn()
	}
	return networkSignature()
}

// rebuild 是整条重建的包装；单元测试可通过 rebuildFn 替换（避免在测试机上真的动网络）。
func (r *Runner) rebuild(reason string) error {
	if r.rebuildFn != nil {
		return r.rebuildFn(reason)
	}
	return r.rebuildTunnel(reason)
}

// normalizeIPLines 把 `ip -o ...` 输出整理成稳定签名：
//   - 去掉隧道接口 homing0 的行（隧道自己不算「换网」）；
//   - 去掉 valid_lft / preferred_lft / expires 这类每秒都在递减的字段，
//     否则签名每 2 秒都不一样，会不停触发重建；
//   - 去掉 `ip -o` 输出的反斜杠续行符，压成单空格并按行排序，
//     避免输出顺序抖动造成误判。
func normalizeIPLines(out, excludeIface string) string {
	var lines []string
	for _, raw := range strings.Split(out, "\n") {
		fields := strings.Fields(strings.TrimSpace(raw))
		if len(fields) == 0 {
			continue
		}
		if excludeIface != "" && lineTouchesIface(fields, excludeIface) {
			continue
		}
		kept := make([]string, 0, len(fields))
		skipNext := false
		for _, f := range fields {
			if skipNext {
				skipNext = false
				continue
			}
			if f == "\\" {
				continue // `ip -o` 的续行分隔符
			}
			f = strings.TrimSuffix(f, "\\")
			if f == "" {
				continue
			}
			switch f {
			case "valid_lft", "preferred_lft", "expires":
				skipNext = true
				continue
			}
			kept = append(kept, f)
		}
		if len(kept) > 0 {
			lines = append(lines, strings.Join(kept, " "))
		}
	}
	sort.Strings(lines)
	return strings.Join(lines, "\n")
}

// lineTouchesIface 判断一行 ip 输出是否属于指定接口（兼容 "dev X" 与 `ip -o` 的 "X\" 写法）。
func lineTouchesIface(fields []string, iface string) bool {
	for i, f := range fields {
		if strings.TrimSuffix(f, "\\") == iface {
			return true
		}
		if f == "dev" && i+1 < len(fields) && strings.TrimSuffix(fields[i+1], "\\") == iface {
			return true
		}
	}
	return false
}

// describeNetworkChange 生成换网原因（写进 events，便于用户判断卡在哪）。
func describeNetworkChange(oldRoute, oldAddr, newRoute, newAddr string) string {
	var parts []string
	if oldRoute != newRoute {
		parts = append(parts, "默认路由变化")
	}
	if oldAddr != newAddr {
		parts = append(parts, "接口地址变化")
	}
	if len(parts) == 0 {
		return "网络变化"
	}
	return strings.Join(parts, "、")
}

// summarizeNetworkSignature 生成一行可读的签名摘要（记录基线时打日志用）。
func summarizeNetworkSignature(routeSig, addrSig string) string {
	defaultRoute := "(无默认路由)"
	if routeSig != "" {
		defaultRoute = strings.SplitN(routeSig, "\n", 2)[0]
	}
	addrCount := 0
	if addrSig != "" {
		addrCount = len(strings.Split(addrSig, "\n"))
	}
	return fmt.Sprintf("默认路由：%s；全局地址 %d 个", defaultRoute, addrCount)
}

// checkNetworkChange 每 2s 调一次：网络签名变化 → 2s 防抖 → 整条重建隧道。
// 规则（与 Android 2.4.2 对齐）：
//   - 无默认路由：等待网络恢复，不重建；
//   - 签名首次记录不算变化（避免启动即重建）；
//   - 网络连续抖动会重置 2s 计时，稳定后只重建一次；
//   - 两次重建间隔至少 10s，避免风暴；
//   - 重建失败 5s 后重试，直到成功或再次换网。
func (r *Runner) checkNetworkChange(now time.Time) {
	routeSig, addrSig, hasDefault, ok := r.networkSignature()
	if !ok {
		return // ip 命令临时失败：跳过本轮，别误判成没网
	}
	if !hasDefault {
		if !r.netNoRouteLogged {
			r.netNoRouteLogged = true
			r.event("当前网络没有默认路由，等待网络恢复后再重建隧道")
		}
		return
	}
	r.netNoRouteLogged = false

	if !r.netSigReady {
		// 首次记录基线：不算换网，不重建
		r.netRouteSig, r.netAddrSig = routeSig, addrSig
		r.netSigReady = true
		r.event("网络签名基线：%s", summarizeNetworkSignature(routeSig, addrSig))
		return
	}

	if routeSig != r.netRouteSig || addrSig != r.netAddrSig {
		// 还没稳定：每次变化都重置 2s 防抖计时
		if r.netPendingAt.IsZero() || routeSig != r.netPendingRoute || addrSig != r.netPendingAddr {
			r.netPendingRoute, r.netPendingAddr = routeSig, addrSig
			r.netPendingAt = now
		}
		// 换网优先：取消上一次重建失败的定时重试，等新签名稳定后再重建
		r.netRetryAt = time.Time{}
	} else if !r.netPendingAt.IsZero() {
		// 抖动后签名又回到基线：取消待定重建
		r.netPendingAt = time.Time{}
	}

	// 上次重建失败：到点重试（重建失败后接口可能暂时不存在，主循环不会退出）
	if !r.netRetryAt.IsZero() && !now.Before(r.netRetryAt) {
		r.netRetryAt = time.Time{}
		_ = r.rebuild("上次重建未成功，重试")
		return
	}

	if r.netPendingAt.IsZero() {
		return
	}
	if now.Sub(r.netPendingAt)+netDebounceSlack < netDebounce {
		return // 防抖窗口未满
	}
	if now.Sub(r.netLastRebuild) < netRebuildMinGap {
		return // 离上次重建太近：保持待定，等最小间隔满足后再重建
	}
	reason := describeNetworkChange(r.netRouteSig, r.netAddrSig, r.netPendingRoute, r.netPendingAddr)
	r.netRouteSig, r.netAddrSig = r.netPendingRoute, r.netPendingAddr
	r.netPendingAt = time.Time{}
	r.event("检测到换网（%s），重建隧道", reason)
	_ = r.rebuild(reason)
}

// rebuildTunnel 整条重建隧道（自动换网 / 手动强制重建共用）：
// Tunnel.Down() → 300ms → tunnel.Up(profile, opts) → 替换 Tunnel、重置探针/疑似故障/候选等状态
// → refreshDiscovery → writeStatus。Up 失败时记 5s 后重试，由主循环驱动，不阻塞控制 socket。
func (r *Runner) rebuildTunnel(reason string) error {
	r.netLastRebuild = time.Now()
	r.netRetryAt = time.Time{}
	r.connectStart = time.Now()
	r.event("重建隧道（%s）", reason)

	old := r.currentTunnel()
	if old != nil {
		if err := old.Down(); err != nil {
			r.event("拆除旧隧道时出错（继续重建）: %v", err)
		}
	}
	// 旧隧道已拆：作废在途/滞留的探针结果，别让旧网络的结论污染新隧道
	r.abortProbe()
	time.Sleep(300 * time.Millisecond)

	nt, err := tunnel.Up(r.Profile, r.opts)
	if err != nil {
		r.netRetryAt = time.Now().Add(netRebuildRetry)
		r.probeNextAt = r.netRetryAt
		r.event("重建失败：%v（%d 秒后重试）", err, int(netRebuildRetry.Seconds()))
		r.writeStatus()
		return err
	}

	r.setTunnel(nt)
	now := time.Now()
	r.resetAfterRebuild(now)
	// 重建完成后以「当前网络」为新基线；否则重建期间网络再抖一下会被误判成新的一次换网
	if routeSig, addrSig, has, ok := r.networkSignature(); ok && has {
		r.netRouteSig, r.netAddrSig, r.netSigReady = routeSig, addrSig, true
	}
	r.netPendingAt = time.Time{}
	r.event("隧道已按当前网络重建（backend=%s，endpoint=%s）", nt.Kind, r.currentEndpoint())
	if r.Profile.Discovery.Enabled {
		r.refreshDiscovery(false)
	} else {
		r.writeStatus()
	}
	return nil
}

// performRebuild 在主循环里执行手动强制重建（控制 socket 请求投递过来的）。
func (r *Runner) performRebuild(reason string) error {
	if reason == "" {
		reason = "手动强制重建"
	}
	r.event("收到手动强制重建请求")
	if err := r.rebuild(reason); err != nil {
		return fmt.Errorf("重建失败：%w", err)
	}
	return nil
}

// requestRebuild 控制 socket 的 goroutine 用：把请求投递给主循环并等待结果。
// 重建必须回主循环做——探针结果、健康检查、状态文件都只在主循环里改，
// 直接在这里重建会与 tick 并发改共享字段。
func (r *Runner) requestRebuild(reason string) error {
	req := rebuildRequest{reason: reason, done: make(chan error, 1)}
	select {
	case r.rebuildCh <- req:
	case <-time.After(3 * time.Second):
		return fmt.Errorf("守护进程忙，重建请求未被受理")
	}
	select {
	case err := <-req.done:
		return err
	case <-time.After(90 * time.Second):
		return fmt.Errorf("等待重建结果超时")
	}
}

// abortProbe 作废在途/滞留的探针结果（递增代次 + 清空缓冲）。
// 重建期间旧隧道上的探针可能正好返回，结果不能用来判定新隧道健康。
func (r *Runner) abortProbe() {
	r.probeSeq++
	r.probeInFlight = false
drain:
	for {
		select {
		case <-r.probeCh:
		default:
			break drain
		}
	}
}

// resetAfterRebuild 重建成功后重置全部健康状态：新隧道等于一次「刚连接」。
func (r *Runner) resetAfterRebuild(now time.Time) {
	r.abortProbe()
	r.probeFailures = 0
	r.probeEverSucceeded = false
	r.probeNextAt = now.Add(probeStartGrace)
	r.probeMode = ""
	r.lastProbeReply = time.Time{}
	r.suspectStage = 0
	r.suspectAt = time.Time{}
	r.suspectDeadline = time.Time{}
	r.recovering = false
	r.lastTxtQuery = time.Time{}
	r.handshakeSeen = false
	r.lastNoHandshakeLog = time.Time{}
	r.lastLossLog = time.Time{}
	r.connectStart = now
	r.lastTrafficAt = now
	r.activeForceUntil = now.Add(forceActiveDur)
	r.lastRxBytes, r.lastTxBytes = 0, 0
	r.lastRotate = time.Time{}
	r.lastProbe = time.Time{}
	r.lastV6WarnAt = time.Time{}
	r.v6CheckedAt = time.Time{} // 网络变了：重新判断本机有没有公网 IPv6
	// 候选端点回到配置里的初始列表；发现到的新端点由 refreshDiscovery 重新并入
	r.candidates = r.Profile.CandidateEndpoints()
	r.candIdx = 0
	if !r.hasLocalIPv6(now) {
		kept := r.candidates[:0]
		for _, ep := range r.candidates {
			if discovery.EndpointIsIPv6(ep) {
				continue
			}
			kept = append(kept, ep)
		}
		r.candidates = kept
	}
}

// queryDiscoveryForSuspect 疑似故障时查公告板：变了就热换，没变继续快探。
func (r *Runner) queryDiscoveryForSuspect(now time.Time) {
	if !r.Profile.Discovery.Enabled {
		r.event("配置没有公告板，继续快探")
		return
	}
	if now.Sub(r.lastTxtQuery) < txtQueryMinGap {
		return
	}
	r.lastTxtQuery = now
	changed, errMsg := r.refreshDiscovery(false)
	if errMsg != "" {
		r.event("疑似故障查公告板失败: %s，继续快探", errMsg)
		return
	}
	if changed {
		r.event("公告板端点已变并热切换，等待握手验证")
		r.clearSuspect()
		return
	}
	// 公告板没变，但本机没有公网 IPv6、当前又停在 v6 端点：公告板里的 v6 对本机不可用，
	// 直接切 v4 候选，别陪着“端点未变”一直等。
	if !r.hasLocalIPv6(now) {
		if cur := r.currentEndpoint(); discovery.EndpointIsIPv6(cur) {
			if alt := r.firstUsableEndpoint(cur, now); alt != "" {
				if applied, err := r.Tunnel.SetEndpoint(alt, 0); err == nil {
					r.event("公告板端点未变，但本机没有公网 IPv6，切换 v4 候选端点 %s", applied)
					r.clearSuspect()
					r.afterEndpointSwitch(applied)
					return
				}
			} else if now.Sub(r.lastV6WarnAt) > 30*time.Second {
				r.lastV6WarnAt = now
				r.event("公告板端点未变；当前是 v6 端点但本机没有公网 IPv6，且没有 v4 候选，无法恢复")
			}
		}
	}
	r.event("公告板端点未变，继续快探 %ds（%ds 内恢复则不重建）",
		r.probeCfg.RecoveryInterval, r.probeCfg.SoftGrace)
}

// refreshDiscovery 查 TXT 并按需热换端点；返回是否发生了端点切换。
// 2.3.6 起守护进程不再周期轮询，只在启动/疑似故障/手动时查。
func (r *Runner) refreshDiscovery(first bool) (bool, string) {
	res := discovery.Fetch(r.Profile)
	r.lastDisc = res
	r.disc.V4 = res.V4
	r.disc.V6 = res.V6
	r.addCandidate(res.V4)
	r.addCandidate(res.V6)
	changed := false
	if res.Error != "" {
		r.disc.LastErr = res.Error
		if first {
			r.event("端点发现失败: %s", res.Error)
		}
	} else {
		r.disc.LastErr = ""
		r.disc.LastOkUnix = time.Now().Unix()
		r.event("端点发现 OK: v4=%q v6=%q ts=%s", res.V4, res.V6, res.TS)
	}
	if r.Profile.Discovery.Enabled && r.Profile.Discovery.AutoFollow && res.Error == "" {
		candidate := discovery.Choose(r.Profile, res)
		current := r.currentEndpoint()
		if candidate != "" && candidate != current {
			if applied, err := r.Tunnel.SetEndpoint(candidate, 0); err == nil {
				r.event("端点已热换（发现）: %s → %s", current, applied)
				r.disc.LastChangeUnix = time.Now().Unix()
				r.afterEndpointSwitch(applied)
				changed = true
			} else {
				r.event("热换端点失败: %v", err)
				r.disc.LastErr = err.Error()
			}
		}
	}
	r.writeStatus()
	return changed, res.Error
}

// ---------------- 握手观察 / 候选轮换（探针不可用时的兜底） ----------------

// checkHandshake 观察握手状态变化：首次握手成功 / 握手丢失，都记一条。
func (r *Runner) checkHandshake() {
	st := r.Tunnel.Snapshot(r.ProfileName, r.disc)
	if st.HandshakeAgeSeconds >= 0 {
		if !r.handshakeSeen {
			r.handshakeSeen = true
			r.event("✅ 握手成功（endpoint=%s，从建立到握手 %ds）", st.Endpoint, int(time.Since(r.connectStart).Seconds()))
		}
		return
	}
	if r.handshakeSeen {
		// 曾经握手过，现在丢了
		if time.Since(r.lastLossLog) > 60*time.Second {
			r.lastLossLog = time.Now()
			r.event("⚠ 握手已丢失（当前 endpoint=%s），隧道可能已不可用", st.Endpoint)
		}
		r.handshakeSeen = false
		return
	}
	// 从来没握手成功：每 15 秒提示一次，方便用户看日志判断卡在哪
	if time.Since(r.connectStart) > 15*time.Second && time.Since(r.lastNoHandshakeLog) > 15*time.Second {
		r.lastNoHandshakeLog = time.Now()
		r.event("… 仍未握手（已等 %ds，当前端点 %s，候选 %d/%d）",
			int(time.Since(r.connectStart).Seconds()), st.Endpoint, r.candIdx+1, len(r.candidates))
	}
}

// ---------------- 工具 ----------------

// hasLocalIPv6 判断本机是否有可用的公网 IPv6（10 秒缓存，避免每 2 秒扫一遍网卡）。
func (r *Runner) hasLocalIPv6(now time.Time) bool {
	if r.v6CheckedAt.IsZero() || now.Sub(r.v6CheckedAt) > 10*time.Second {
		r.v6CheckedAt = now
		r.v6Usable = discovery.HasGlobalIPv6()
	}
	return r.v6Usable
}

// firstUsableEndpoint 从候选里挑一个不是当前端点、且本机可用的端点。
func (r *Runner) firstUsableEndpoint(current string, now time.Time) string {
	hasV6 := r.hasLocalIPv6(now)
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

// addCandidate 把发现到的端点并入候选列表（去重）；本机没有 IPv6 时不收 v6 端点。
func (r *Runner) addCandidate(endpoint string) {
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" {
		return
	}
	if discovery.EndpointIsIPv6(endpoint) && !r.hasLocalIPv6(time.Now()) {
		return
	}
	for _, c := range r.candidates {
		if c == endpoint {
			return
		}
	}
	r.candidates = append(r.candidates, endpoint)
}

func (r *Runner) currentEndpoint() string {
	if st, err := tunnel.ReadStatusFile(); err == nil && st.Endpoint != "" {
		return st.Endpoint
	}
	if st := r.Tunnel.Snapshot(r.ProfileName, r.disc); st.Endpoint != "" {
		return st.Endpoint
	}
	return ""
}
