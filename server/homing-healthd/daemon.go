package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// 守护循环的固定节拍与超时。
const (
	tickInterval     = time.Second      // 主循环节拍（探测调度精度 1s）
	snapshotInterval = 10 * time.Second // selfheal.json 快照间隔
	probeTimeout     = 3 * time.Second  // 单次探测整体超时（HTTP 探测 3s）
	actionTimeout    = 60 * time.Second // 单次动作整体超时（all 模式两次尝试各 25s）
)

// daemonConfig 是 daemon 的启动参数（来自命令行 flag / 环境变量）。
type daemonConfig struct {
	Mode          string        // all / split
	DataDir       string        // 数据目录（事件与快照写到其下的 health/）
	DryRun        bool          // 只记录事件不真正重启
	Enabled       bool          // false 时只探测告警，不执行动作
	Grace         time.Duration // 启动宽限
	ProbeInterval time.Duration // 正常探测间隔
	Logger        *log.Logger
}

// probeOutcome 是一次异步探测的返回结果。
type probeOutcome struct {
	name   string
	at     time.Time
	result ProbeResult
}

// daemon 负责任务调度：探测 → 状态机 → 必要且安全时才重启组件。
type daemon struct {
	mode          string
	dataDir       string
	healthDir     string
	eventsPath    string
	selfhealPath  string
	dryRun        bool
	enabled       bool
	grace         time.Duration
	graceUntil    time.Time
	probeInterval time.Duration

	components []*componentState
	events     *eventRing
	restarter  restarter
	logger     *log.Logger
	now        func() time.Time

	// 日志/快照去重状态（避免刷屏）
	lastStatus      map[string]string
	graceWarned     map[string]bool
	lastSnapshotEnd time.Time
	lastSnapshotErr string
}

// newDaemon 构造守护进程（读取组件表、选择动作执行器）。
func newDaemon(cfg daemonConfig) *daemon {
	if cfg.Logger == nil {
		cfg.Logger = log.New(os.Stdout, "", 0)
	}
	mode := strings.ToLower(strings.TrimSpace(cfg.Mode))
	if mode != "all" && mode != "split" {
		cfg.Logger.Printf("%s [healthd] 警告：未知运行模式 %q，按 all 处理", nowStamp(), cfg.Mode)
		mode = "all"
	}
	if cfg.ProbeInterval <= 0 {
		cfg.ProbeInterval = probeIntervalDefault
	}
	if cfg.Grace < 0 {
		cfg.Grace = 0
	}

	healthDir := filepath.Join(cfg.DataDir, "health")
	var runner restarter = &allRestarter{servicesDir: "/etc/homing/services"}
	if mode == "split" {
		runner = &splitRestarter{}
	}

	now := time.Now
	d := &daemon{
		mode:            mode,
		dataDir:         cfg.DataDir,
		healthDir:       healthDir,
		eventsPath:      filepath.Join(healthDir, "events.json"),
		selfhealPath:    filepath.Join(healthDir, "selfheal.json"),
		dryRun:          cfg.DryRun,
		enabled:         cfg.Enabled,
		grace:           cfg.Grace,
		graceUntil:      now().Add(cfg.Grace),
		probeInterval:   cfg.ProbeInterval,
		events:          newEventRing(eventsRetain),
		restarter:       runner,
		logger:          cfg.Logger,
		now:             now,
		lastStatus:      make(map[string]string),
		graceWarned:     make(map[string]bool),
		lastSnapshotEnd: time.Time{},
	}
	for _, spec := range defaultComponentSpecs() {
		d.components = append(d.components, newComponentState(spec))
	}
	// 恢复上一次运行留下的事件历史（healthd 自己也可能被重启）。
	for _, ev := range readEventsFile(d.eventsPath) {
		d.events.add(ev)
	}
	return d
}

// defaultComponentSpecs 返回受管组件表：探测地址、心跳阈值与重启目标。
func defaultComponentSpecs() []componentSpec {
	return []componentSpec{
		{
			Name:      "core",
			Kind:      probeKindHTTP,
			URL:       "http://127.0.0.1:51821/readyz",
			Service:   "core",
			Container: "homing-core",
		},
		{
			Name:      "stun",
			Kind:      probeKindHTTP,
			URL:       "http://127.0.0.1:51831/readyz",
			Service:   "stun",
			Container: "homing-stun",
		},
		{
			Name:       "admin",
			Kind:       probeKindHTTP,
			URL:        "http://127.0.0.1:51822/healthz",
			DisplayURL: "http://127.0.0.1:51822/readyz",
			Service:    "admin",
			Container:  "homing-admin",
		},
		{
			// plumber 每轮写心跳；出口启用后 ok=true 且年龄 ≤45s 视为正常。
			// 出口未启用（管理台关闭 / 分容器模式按需停止容器）时跳过探测，避免误重启。
			Name:      "plumb",
			Kind:      probeKindHeartbeat,
			File:      "plumb.json",
			MaxAge:    45 * time.Second,
			Require:   requireEgress,
			Service:   "plumb",
			Container: "homing-egress",
		},
		{
			// proxy-runner 每 2s 写心跳（代理关闭时也写 ok=true 的空闲心跳）。
			// 只有“出口启用且 remote 模式”才需要 homing-proxy；本机 TUN 模式会停掉该容器。
			Name:      "proxy",
			Kind:      probeKindHeartbeat,
			File:      "proxy.json",
			MaxAge:    30 * time.Second,
			Require:   requireRemote,
			Service:   "proxy",
			Container: "homing-proxy",
		},
	}
}

// logf 输出带时间戳的中文日志（时间格式与其它组件一致）。
func (d *daemon) logf(format string, args ...any) {
	d.logger.Printf("%s [healthd] %s", nowStamp(), fmt.Sprintf(format, args...))
}

// nowStamp 返回当前时间的 RFC3339 字符串。
func nowStamp() string {
	return time.Now().Format("2006-01-02T15:04:05-07:00")
}

// run 是守护主循环：按 1s 节拍调度探测，探测结果回到主协程串行处理，
// 保证状态机与动作执行不会互相竞争。
func (d *daemon) run(ctx context.Context) {
	defer func() {
		if rec := recover(); rec != nil {
			// 主循环 panic 属于代码缺陷：记录后退出，交给 tini / compose 重启，
			// 避免进程「活着但不再自愈」的假健康状态。
			d.logf("自愈主循环 panic，进程退出等待容器重启：%v", rec)
			os.Exit(1)
		}
	}()

	d.logf("homing-healthd %s 启动：mode=%s，动作=%s，dry-run=%v，enabled=%v，数据目录=%s，探测间隔=%s，启动宽限=%s",
		Version, d.mode, d.restarter.describe(), d.dryRun, d.enabled, d.dataDir, d.probeInterval, d.grace)
	if err := os.MkdirAll(d.healthDir, 0o755); err != nil {
		d.logf("创建健康目录 %s 失败：%v", d.healthDir, err)
	}
	d.persistEvents()
	d.writeSnapshot(d.now())

	nextProbe := make(map[string]time.Time, len(d.components))
	inFlight := make(map[string]bool, len(d.components))
	compByName := make(map[string]*componentState, len(d.components))
	for _, c := range d.components {
		nextProbe[c.spec.Name] = d.now() // 启动后立即探测一轮
		compByName[c.spec.Name] = c
	}
	results := make(chan probeOutcome, len(d.components)*2)

	ticker := time.NewTicker(tickInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			d.logf("收到退出信号，停止自愈守护")
			d.writeSnapshot(d.now())
			return
		case now := <-ticker.C:
			for _, c := range d.components {
				name := c.spec.Name
				if inFlight[name] || now.Before(nextProbe[name]) {
					continue
				}
				inFlight[name] = true
				nextProbe[name] = now.Add(d.probeIntervalFor(c))
				go d.probeAsync(ctx, c.spec, results)
			}
			if now.Sub(d.lastSnapshotEnd) >= snapshotInterval {
				d.writeSnapshot(now)
			}
		case outcome := <-results:
			inFlight[outcome.name] = false
			c := compByName[outcome.name]
			if c == nil {
				continue
			}
			d.handleProbe(ctx, c, outcome)
		}
	}
}

// probeIntervalFor 返回组件当前探测间隔：failed 后降为 5min 一次。
func (d *daemon) probeIntervalFor(c *componentState) time.Duration {
	if c.isFailed() {
		return failedProbeInterval
	}
	return d.probeInterval
}

// probeAsync 在独立协程里执行探测；任何 panic 都转成一次失败，保证守护进程不崩。
func (d *daemon) probeAsync(ctx context.Context, spec componentSpec, out chan<- probeOutcome) {
	at := d.now()
	defer func() {
		if rec := recover(); rec != nil {
			out <- probeOutcome{
				name:   spec.Name,
				at:     at,
				result: ProbeResult{Detail: fmt.Sprintf("探测 panic：%v", rec)},
			}
		}
	}()
	pctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	res := probe(pctx, spec, d.healthDir, d.dataDir, at)
	out <- probeOutcome{name: spec.Name, at: at, result: res}
}

// handleProbe 处理一次探测结果：更新状态机，满足条件时执行重启动作。
func (d *daemon) handleProbe(ctx context.Context, c *componentState, outcome probeOutcome) {
	act, reason := c.observe(outcome.at, outcome.result)
	d.noteStatus(c)
	if !act {
		return
	}
	name := c.spec.Name
	if !d.enabled {
		d.logf("自愈动作已禁用（SELFHEAL_ENABLED=0），跳过 component=%s reason=%s", name, reason)
		return
	}
	if outcome.at.Before(d.graceUntil) {
		// 启动宽限：容器刚启动时 core/admin 等本来就需要时间，避免误重启。
		if !d.graceWarned[name] {
			d.graceWarned[name] = true
			d.logf("启动宽限期内（剩余 %s），暂不重启 component=%s reason=%s",
				d.graceUntil.Sub(outcome.at).Round(time.Second), name, reason)
		}
		return
	}
	d.doAction(ctx, c, reason)
}

// doAction 执行一次动作（或 dry-run 只记录），并写事件/刷新状态。
func (d *daemon) doAction(ctx context.Context, c *componentState, reason string) {
	name := c.spec.Name
	started := d.now()
	var (
		output string
		err    error
	)
	if d.dryRun {
		d.logf("【dry-run】将重启 component=%s reason=%s", name, reason)
	} else {
		d.logf("触发自愈动作 component=%s reason=%s", name, reason)
		actCtx, cancel := context.WithTimeout(ctx, actionTimeout)
		output, err = d.restarter.restart(actCtx, c.spec)
		cancel()
	}
	ended := d.now()
	ok := err == nil
	c.recordAction(ended, ok, errText(err))
	d.noteStatus(c)

	ev := Event{
		At:         ended.Format(time.RFC3339),
		Component:  name,
		Action:     "restart",
		Reason:     reason,
		OK:         ok,
		DurationMs: ended.Sub(started).Milliseconds(),
		DryRun:     d.dryRun,
	}
	if err != nil {
		ev.Detail = truncate(err.Error(), 300)
	}
	d.events.add(ev)
	d.persistEvents()
	// 动作后立即刷新一次快照，管理台不必等下一个 10s 周期。
	d.writeSnapshot(ended)

	if d.dryRun {
		return
	}
	used := ended.Sub(started).Round(time.Millisecond)
	if ok {
		d.logf("自愈动作成功 component=%s 用时 %s 输出=%s", name, used, truncate(output, 300))
	} else {
		d.logf("自愈动作失败 component=%s 用时 %s err=%v 输出=%s", name, used, err, truncate(output, 300))
	}
}

// noteStatus 只在状态变化时打日志，避免每 10s 刷屏。
func (d *daemon) noteStatus(c *componentState) {
	cs := c.snapshot()
	prev, seen := d.lastStatus[cs.Name]
	if seen && prev == cs.Status {
		return
	}
	d.lastStatus[cs.Name] = cs.Status
	if !seen {
		d.logf("组件状态 component=%s status=%s detail=%s", cs.Name, cs.Status, cs.Detail)
		return
	}
	d.logf("组件状态变化 component=%s %s → %s detail=%s", cs.Name, prev, cs.Status, cs.Detail)
}

// persistEvents 原子写 events.json（保留最近 200 条）。
func (d *daemon) persistEvents() {
	if err := writeJSONAtomic(d.eventsPath, eventsFile{Events: d.events.list()}); err != nil {
		d.logf("写自愈事件失败：%v", err)
	}
}

// writeSnapshot 原子写 selfheal.json（每 10s 一次）；同样的错误只记一次。
func (d *daemon) writeSnapshot(now time.Time) {
	d.lastSnapshotEnd = now
	if err := writeJSONAtomic(d.selfhealPath, d.snapshot(now)); err != nil {
		msg := err.Error()
		if msg != d.lastSnapshotErr {
			d.lastSnapshotErr = msg
			d.logf("写自愈快照失败：%v", err)
		}
		return
	}
	d.lastSnapshotErr = ""
}

// snapshot 生成实时状态快照（/status 与 selfheal.json 共用）。
func (d *daemon) snapshot(now time.Time) Snapshot {
	snap := Snapshot{
		Version:    Version,
		Mode:       d.mode,
		UpdatedAt:  formatTime(now),
		Components: make([]ComponentStatus, 0, len(d.components)),
	}
	for _, c := range d.components {
		snap.Components = append(snap.Components, c.snapshot())
	}
	snap.Events = d.events.list()
	return snap
}

// errText 返回错误的字符串（nil 安全）。
func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
