package main

import (
	"strings"
	"testing"
	"time"
)

// testBase 是状态机单测的固定基准时间，避免依赖真实时钟。
var testBase = time.Date(2026, 12, 5, 23, 30, 0, 0, time.Local)

func failResult() ProbeResult { return ProbeResult{Detail: "探测失败：连接被拒绝"} }
func okResult() ProbeResult   { return ProbeResult{OK: true} }

// TestObserveTriggersAfterThreeFailures 验证「连续 3 次失败才动作」。
func TestObserveTriggersAfterThreeFailures(t *testing.T) {
	c := newComponentState(componentSpec{Name: "core"})
	for i := 1; i <= 2; i++ {
		act, _ := c.observe(testBase.Add(time.Duration(i)*10*time.Second), failResult())
		if act {
			t.Fatalf("连续第 %d 次失败不应触发动作", i)
		}
	}
	act, reason := c.observe(testBase.Add(30*time.Second), failResult())
	if !act {
		t.Fatal("连续 3 次失败应触发动作")
	}
	if !strings.Contains(reason, "连续 3 次") {
		t.Fatalf("触发原因应包含连续失败次数，实际为 %q", reason)
	}
	if got := c.failuresCount(); got != failThreshold {
		t.Fatalf("动作前失败计数应为 %d，实际 %d", failThreshold, got)
	}
	if cs := c.snapshot(); cs.Status != StatusFailed {
		t.Fatalf("达到阈值后状态应为 failed，实际 %s", cs.Status)
	}

	// 记录动作后：失败计数清零、重启次数 +1、进入 15s 退避。
	actionAt := testBase.Add(30 * time.Second)
	c.recordAction(actionAt, true, "")
	if got := c.failuresCount(); got != 0 {
		t.Fatalf("动作后失败计数应清零，实际 %d", got)
	}
	cs := c.snapshot()
	if cs.Restarts != 1 {
		t.Fatalf("成功重启次数应为 1，实际 %d", cs.Restarts)
	}
	if want := actionAt.Add(backoffSteps[0]); !c.nextActionAfter.Equal(want) {
		t.Fatalf("第一次动作后应退避 %s，实际到 %s", backoffSteps[0], c.nextActionAfter)
	}
}

// TestActionCooldownBlocksEarlyRetrigger 验证退避窗口内不会重复动作。
func TestActionCooldownBlocksEarlyRetrigger(t *testing.T) {
	c := newComponentState(componentSpec{Name: "core"})
	now := testBase
	for i := 1; i <= 3; i++ {
		act, _ := c.observe(now, failResult())
		if i < 3 && act {
			t.Fatalf("第 %d 次失败不应动作", i)
		}
		if i == 3 && !act {
			t.Fatal("第 3 次失败应动作")
		}
		now = now.Add(10 * time.Second)
	}
	actionAt := testBase.Add(20 * time.Second)
	c.recordAction(actionAt, true, "")

	// 15s 退避窗口内：即使连续失败也不再动作。
	for i := 1; i <= 3; i++ {
		act, _ := c.observe(actionAt.Add(time.Duration(i)*time.Second), failResult())
		if act {
			t.Fatalf("退避窗口内（+%ds）不应触发动作", i)
		}
	}
	// 越过退避窗口后，仍连续失败则再次动作。
	act, _ := c.observe(actionAt.Add(backoffSteps[0]+time.Second), failResult())
	if !act {
		t.Fatal("退避结束后连续失败应再次触发动作")
	}
}

// TestBackoffEscalationAndFailedState 验证退避序列 15s→45s→2m→5m 及 failed 降频。
func TestBackoffEscalationAndFailedState(t *testing.T) {
	c := newComponentState(componentSpec{Name: "core"})
	want := []time.Duration{15 * time.Second, 45 * time.Second, 2 * time.Minute, 5 * time.Minute}
	for i := 1; i <= 3; i++ {
		at := testBase.Add(time.Duration(i) * time.Hour)
		c.recordAction(at, true, "")
		if got := c.nextActionAfter.Sub(at); got != want[i-1] {
			t.Fatalf("第 %d 次动作后应退避 %s，实际 %s", i, want[i-1], got)
		}
		if c.isFailed() {
			t.Fatalf("连续第 %d 次动作不应标记 failed", i)
		}
	}

	at := testBase.Add(4 * time.Hour)
	c.recordAction(at, true, "")
	if !c.isFailed() {
		t.Fatal("连续 4 次动作后应标记 failed")
	}
	if got := c.nextActionAfter.Sub(at); got != failedActionGap {
		t.Fatalf("failed 后动作间隔应为 %s，实际 %s", failedActionGap, got)
	}

	// failed 状态下：30 分钟内探测失败不动作。
	act, _ := c.observe(at.Add(10*time.Minute), failResult())
	if act {
		t.Fatal("failed 状态下 30 分钟内不应再次动作")
	}
	// 超过 30 分钟仍失败：允许再次动作。
	act, reason := c.observe(at.Add(failedActionGap+time.Minute), failResult())
	if !act {
		t.Fatal("failed 状态超过 30 分钟仍失败应再次动作")
	}
	if !strings.Contains(reason, "failed") {
		t.Fatalf("failed 状态的触发原因应包含 failed，实际为 %q", reason)
	}
}

// TestHealthyResetClearsEscalation 验证健康 10min 后清零退避与动作计数。
func TestHealthyResetClearsEscalation(t *testing.T) {
	c := newComponentState(componentSpec{Name: "core"})
	for i := 1; i <= actionAttemptLimit; i++ {
		c.recordAction(testBase.Add(time.Duration(i)*time.Minute), true, "")
	}
	if !c.isFailed() {
		t.Fatal("连续 4 次动作后应标记 failed")
	}

	recoverAt := testBase.Add(10 * time.Minute)
	if act, _ := c.observe(recoverAt, okResult()); act {
		t.Fatal("探测成功后不应触发动作")
	}
	if c.isFailed() {
		t.Fatal("探测成功后应立即解除 failed 状态")
	}
	if c.attempts != actionAttemptLimit {
		t.Fatalf("健康未满 10min 时动作计数不应清零，实际 %d", c.attempts)
	}

	// 健康 9m59s：仍未清零。
	c.observe(recoverAt.Add(healthyResetAfter-time.Second), okResult())
	if c.attempts != actionAttemptLimit {
		t.Fatal("健康未满 10min 时动作计数不应清零")
	}
	// 连续健康满 10min：动作计数与退避清零。
	c.observe(recoverAt.Add(healthyResetAfter), okResult())
	if c.attempts != 0 || c.backoffIdx != 0 || c.failed {
		t.Fatalf("健康 10min 后应清零：attempts=%d backoffIdx=%d failed=%v", c.attempts, c.backoffIdx, c.failed)
	}
}

// TestFailureStreakResetBySuccess 验证一次成功会打断连续失败计数。
func TestFailureStreakResetBySuccess(t *testing.T) {
	c := newComponentState(componentSpec{Name: "core"})
	c.observe(testBase, failResult())
	c.observe(testBase.Add(10*time.Second), failResult())
	act, _ := c.observe(testBase.Add(20*time.Second), okResult())
	if act {
		t.Fatal("探测成功不应触发动作")
	}
	if got := c.failuresCount(); got != 0 {
		t.Fatalf("探测成功后失败计数应清零，实际 %d", got)
	}
	cs := c.snapshot()
	if cs.Status != StatusOK {
		t.Fatalf("探测成功后状态应为 ok，实际 %s", cs.Status)
	}
	if cs.LastOk == "" {
		t.Fatal("探测成功后应记录 lastOk")
	}
}

// TestDegradedDoesNotTriggerAction 验证 degraded 只告警、不重启。
func TestDegradedDoesNotTriggerAction(t *testing.T) {
	c := newComponentState(componentSpec{Name: "stun"})
	for i := 1; i <= 5; i++ {
		act, _ := c.observe(testBase.Add(time.Duration(i)*10*time.Second),
			ProbeResult{OK: true, Degraded: true, Detail: "readyz=degraded"})
		if act {
			t.Fatalf("第 %d 次 degraded 探测不应触发动作", i)
		}
	}
	cs := c.snapshot()
	if cs.Status != StatusDegraded {
		t.Fatalf("degraded 探测后状态应为 degraded，实际 %s", cs.Status)
	}
}

// TestInitialStatus 验证尚未探测时的初始状态。
func TestInitialStatus(t *testing.T) {
	c := newComponentState(componentSpec{Name: "proxy"})
	cs := c.snapshot()
	if cs.Status != StatusDegraded {
		t.Fatalf("初始状态应为 degraded，实际 %s", cs.Status)
	}
	if cs.Detail != "等待首次探测" {
		t.Fatalf("初始 detail 应为「等待首次探测」，实际 %q", cs.Detail)
	}
	if cs.LastProbe != "" || cs.LastOk != "" || cs.NextActionAfter != "" {
		t.Fatalf("初始时间字段应为空：%+v", cs)
	}
}

// TestRecordActionFailure 验证动作失败时的展示与计数。
func TestRecordActionFailure(t *testing.T) {
	c := newComponentState(componentSpec{Name: "core"})
	c.recordAction(testBase, false, "sv: 服务目录不存在")
	cs := c.snapshot()
	if cs.Restarts != 0 {
		t.Fatalf("动作失败不应增加重启次数，实际 %d", cs.Restarts)
	}
	if !strings.Contains(cs.Detail, "重启失败") {
		t.Fatalf("动作失败后 detail 应包含失败原因，实际 %q", cs.Detail)
	}
	if c.attempts != 1 {
		t.Fatalf("动作失败也应计入连续动作次数，实际 %d", c.attempts)
	}
}
