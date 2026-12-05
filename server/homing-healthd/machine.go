package main

import (
	"fmt"
	"sync"
	"time"
)

// 自愈策略参数（与规格第 3 节一致）。
const (
	failThreshold        = 3                // 连续失败多少次触发动作
	startupGraceDefault  = 60 * time.Second // 启动宽限：期间只探测不动作
	probeIntervalDefault = 10 * time.Second // 正常探测间隔
	failedProbeInterval  = 5 * time.Minute  // 进入 failed 后降频探测
	healthyResetAfter    = 10 * time.Minute // 连续健康多久后清零退避与计数
	failedActionGap      = 30 * time.Minute // failed 后两次动作的最小间隔
	actionAttemptLimit   = 4                // 连续动作多少次后标记 failed
)

// backoffSteps 是动作后的退避序列：15s → 45s → 2min → 5min。
var backoffSteps = []time.Duration{15 * time.Second, 45 * time.Second, 2 * time.Minute, 5 * time.Minute}

// componentState 维护单个组件的探测状态与自愈退避状态。
// 所有可变字段由 mu 保护：HTTP 快照与探测循环并发访问。
type componentState struct {
	mu   sync.Mutex
	spec componentSpec

	// 探测状态
	probedOnce  bool
	lastProbe   time.Time
	lastProbeOK bool
	lastOk      time.Time
	detail      string
	degraded    bool
	failures    int

	// 动作与退避状态
	restarts        int // 成功重启次数（累计，展示用）
	attempts        int // 连续动作次数（连续健康 10min 后清零）
	backoffIdx      int
	failed          bool // 连续动作 4 次仍不健康：降频探测、每 30min 最多动作一次
	lastAction      time.Time
	nextActionAfter time.Time
	healthySince    time.Time
}

// newComponentState 创建组件状态。
func newComponentState(spec componentSpec) *componentState {
	return &componentState{spec: spec}
}

// observe 记录一次探测结果，并判断是否需要执行重启动作。
// 返回 act=true 时调用方还需检查启动宽限/禁用开关，再执行动作并调用 recordAction。
func (s *componentState) observe(now time.Time, res ProbeResult) (act bool, reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.lastProbe = now
	s.lastProbeOK = res.OK
	s.probedOnce = true
	s.detail = res.Detail

	if res.OK {
		s.failures = 0
		s.degraded = res.Degraded
		if s.degraded && s.detail == "" {
			s.detail = "组件自报 degraded"
		}
		s.lastOk = now
		if s.failed {
			// 从 failed 恢复：立刻回到正常探测频率；退避等级保留到连续健康 10min 后清零。
			s.failed = false
			if !s.lastAction.IsZero() {
				s.nextActionAfter = s.lastAction.Add(backoffSteps[len(backoffSteps)-1])
			}
		}
		if s.healthySince.IsZero() {
			s.healthySince = now
		} else if now.Sub(s.healthySince) >= healthyResetAfter {
			s.attempts = 0
			s.backoffIdx = 0
			s.nextActionAfter = time.Time{}
			s.healthySince = now
		}
		return false, ""
	}

	// 探测失败
	s.degraded = false
	s.healthySince = time.Time{}
	s.failures++
	if s.detail == "" {
		s.detail = "探测失败"
	}

	if s.failed {
		// failed 降频状态：探测改 5min 一次，且每 30min 最多动作一次。
		if s.canAct(now, failedActionGap) {
			return true, fmt.Sprintf("failed 状态未恢复（第 %d 次失败）", s.failures)
		}
		return false, ""
	}
	if s.failures < failThreshold {
		return false, ""
	}
	if !s.canAct(now, 0) {
		// 退避窗口内：继续保持探测，等窗口结束后的下一次失败再动作。
		return false, ""
	}
	return true, fmt.Sprintf("连续 %d 次探测失败", s.failures)
}

// canAct 判断当前是否已越过退避窗口；extraGap 用于 failed 状态的额外最小间隔。
func (s *componentState) canAct(now time.Time, extraGap time.Duration) bool {
	if !s.nextActionAfter.IsZero() && now.Before(s.nextActionAfter) {
		return false
	}
	if extraGap > 0 && !s.lastAction.IsZero() && now.Sub(s.lastAction) < extraGap {
		return false
	}
	return true
}

// recordAction 记录一次动作结果并推进退避。
// ok=false 时把失败原因写进 detail，供快照展示（下一次探测会覆盖）。
func (s *componentState) recordAction(now time.Time, ok bool, detail string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.lastAction = now
	s.attempts++
	s.failures = 0
	if ok {
		s.restarts++
	} else if detail != "" {
		s.detail = "重启失败：" + detail
		s.degraded = false
	}

	if s.attempts >= actionAttemptLimit {
		// 连续第 4 次动作仍不健康：标记 failed，降频探测 + 每 30 分钟最多动作一次。
		s.failed = true
		s.backoffIdx = len(backoffSteps) - 1
		s.nextActionAfter = now.Add(failedActionGap)
		return
	}
	idx := s.attempts - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(backoffSteps) {
		idx = len(backoffSteps) - 1
	}
	s.backoffIdx = idx
	s.nextActionAfter = now.Add(backoffSteps[idx])
}

// failuresCount 返回当前连续失败次数（并发安全）。
func (s *componentState) failuresCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.failures
}

// isFailed 返回是否处于 failed 降频状态（并发安全）。
func (s *componentState) isFailed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.failed
}

// snapshot 生成组件状态快照。
func (s *componentState) snapshot() ComponentStatus {
	s.mu.Lock()
	defer s.mu.Unlock()

	status := StatusOK
	switch {
	case s.failed || s.failures >= failThreshold:
		status = StatusFailed
	case !s.probedOnce:
		status = StatusDegraded
	case !s.lastProbeOK:
		status = StatusDegraded
	case s.degraded:
		status = StatusDegraded
	}

	detail := s.detail
	if detail == "" && !s.probedOnce {
		detail = "等待首次探测"
	}

	return ComponentStatus{
		Name:            s.spec.Name,
		Status:          status,
		Detail:          detail,
		LastProbe:       formatTime(s.lastProbe),
		LastOk:          formatTime(s.lastOk),
		Failures:        s.failures,
		Restarts:        s.restarts,
		NextActionAfter: formatTime(s.nextActionAfter),
	}
}
