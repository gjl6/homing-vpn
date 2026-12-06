package main

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// 动作命令超时（规格：all 模式 force-stop+start 两步合计 25s、失败重试一次；
// split 模式 docker restart 超时 10s）。
const (
	allActionAttemptTimeout = 25 * time.Second
	dockerRestartTimeout    = 10 * time.Second
	actionRetryCount        = 2 // 总共尝试次数（首次 + 失败重试一次）
)

// restarter 执行一次组件重启；按运行模式实现两套策略。
type restarter interface {
	// restart 重启组件，返回可读输出摘要与错误。
	restart(ctx context.Context, spec componentSpec) (string, error)
	// describe 返回人读的模式说明，用于启动日志。
	describe() string
}

// allRestarter：单容器模式，用 runit 的 sv 管理服务。
//
// 不用 `sv restart`：它对被 SIGSTOP 卡死的进程不可靠。先 force-stop
// （TERM 后 KILL，确保卡死进程也被换掉），再 start；失败重试一次。
type allRestarter struct {
	servicesDir string
}

// describe 返回模式说明。
func (r *allRestarter) describe() string {
	return "all（sv force-stop + start，服务目录 " + r.servicesDir + "）"
}

// svServiceRunning 查询 runit 服务当前是否处于 run 状态。
// `sv start` 在「服务已被 runsv 自动拉起」等竞态下可能返回非 0，因此动作是否成功
// 以 `sv status` 实际状态为准，避免误报失败后反复重试。
func svServiceRunning(ctx context.Context, dir string) bool {
	checkCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := runCommand(checkCtx, "sv", "status", dir)
	if err != nil {
		return false
	}
	return strings.HasPrefix(strings.TrimSpace(out), "run:")
}

// restart 先 force-stop 再 start；两步合计 25s 超时，失败重试一次。
func (r *allRestarter) restart(ctx context.Context, spec componentSpec) (string, error) {
	dir := filepath.Join(r.servicesDir, spec.Service)
	var (
		lastErr error
		outputs []string
	)
	for attempt := 1; attempt <= actionRetryCount; attempt++ {
		attemptCtx, cancel := context.WithTimeout(ctx, allActionAttemptTimeout)
		stopOut, stopErr := runCommand(attemptCtx, "sv", "-w", "10", "force-stop", dir)
		startOut, startErr := runCommand(attemptCtx, "sv", "start", dir)
		// 以 sv status 的实际状态为准：最多等 2s 让 runsv 把进程拉起来。
		running := false
		deadline := time.Now().Add(2 * time.Second)
		for {
			if svServiceRunning(attemptCtx, dir) {
				running = true
				break
			}
			if time.Now().After(deadline) || attemptCtx.Err() != nil {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		cancel()
		if out := strings.TrimSpace(stopOut); out != "" {
			outputs = append(outputs, "force-stop: "+out)
		}
		if out := strings.TrimSpace(startOut); out != "" {
			outputs = append(outputs, "start: "+out)
		}
		if running {
			return strings.Join(outputs, " | "), nil
		}
		lastErr = fmt.Errorf("第 %d 次尝试失败（force-stop: %v；start: %v）", attempt, stopErr, startErr)
		if ctx.Err() != nil {
			break
		}
	}
	return strings.Join(outputs, " | "), lastErr
}

// splitRestarter：分容器模式，用 docker restart 重启同名容器。
type splitRestarter struct{}

// describe 返回模式说明。
func (r *splitRestarter) describe() string {
	return "split（docker restart 容器）"
}

// restart 执行 docker restart，整体超时 10s。
func (r *splitRestarter) restart(ctx context.Context, spec componentSpec) (string, error) {
	rctx, cancel := context.WithTimeout(ctx, dockerRestartTimeout)
	defer cancel()
	out, err := runCommand(rctx, "docker", "restart", spec.Container)
	msg := strings.TrimSpace(out)
	if err == nil {
		return msg, nil
	}
	if rctx.Err() != nil {
		return msg, fmt.Errorf("docker restart %s 超时（%s）：%v", spec.Container, dockerRestartTimeout, err)
	}
	if msg != "" {
		return msg, fmt.Errorf("docker restart %s 失败：%v：%s", spec.Container, err, truncate(msg, 200))
	}
	return "", fmt.Errorf("docker restart %s 失败：%v", spec.Container, err)
}

// runCommand 执行命令并合并 stdout/stderr（事件与日志里要能看到失败原因）。
func runCommand(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}
