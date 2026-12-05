package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "%s [healthd] 启动失败：%v\n", nowStamp(), err)
		os.Exit(1)
	}
}

// run 解析参数、启动 HTTP 接口与守护主循环，并在收到 TERM/INT 时优雅退出。
func run() error {
	var (
		mode     = flag.String("mode", envString("HOMING_MODE", "all"), "运行模式：all=单容器 runit，split=分容器 docker")
		dryRun   = flag.Bool("dry-run", envBool("SELFHEAL_DRY_RUN", false), "只记录自愈事件，不真正重启组件")
		enabled  = flag.Bool("enabled", envBool("SELFHEAL_ENABLED", true), "是否允许执行重启动作（false 时只探测告警）")
		listen   = flag.String("listen", envString("HEALTHD_LISTEN", "127.0.0.1:51825"), "HTTP 监听地址")
		dataDir  = flag.String("data", envString("DATA_DIR", "/data"), "数据目录（事件与快照写到其中的 health/）")
		grace    = flag.Duration("grace", envDuration("SELFHEAL_STARTUP_GRACE", startupGraceDefault), "启动宽限期，期间不执行动作")
		interval = flag.Duration("interval", envDuration("SELFHEAL_PROBE_INTERVAL", probeIntervalDefault), "正常探测间隔")
		version  = flag.Bool("version", false, "打印版本后退出")
	)
	flag.Parse()

	if *version {
		fmt.Printf("homing-healthd %s\n", Version)
		return nil
	}

	logger := log.New(os.Stdout, "", 0)
	d := newDaemon(daemonConfig{
		Mode:          *mode,
		DataDir:       *dataDir,
		DryRun:        *dryRun,
		Enabled:       *enabled,
		Grace:         *grace,
		ProbeInterval: *interval,
		Logger:        logger,
	})

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	srv := &http.Server{
		Addr:              *listen,
		Handler:           d.handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	httpErr := make(chan error, 1)
	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				httpErr <- fmt.Errorf("HTTP 服务 panic：%v", rec)
			}
		}()
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			httpErr <- fmt.Errorf("HTTP 服务异常退出（%s）：%w", *listen, err)
		}
	}()

	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		d.run(ctx)
	}()

	select {
	case <-ctx.Done():
		d.logf("收到退出信号，准备退出")
	case err := <-httpErr:
		stop()
		<-runDone
		return err
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
	<-runDone
	return nil
}

// envString 读取环境变量；空值回落到默认值。
func envString(key, def string) string {
	if v, ok := os.LookupEnv(key); ok {
		if v = strings.TrimSpace(v); v != "" {
			return v
		}
	}
	return def
}

// envBool 读取布尔环境变量（1/true/yes/on 为真）。
func envBool(key string, def bool) bool {
	v, ok := os.LookupEnv(key)
	if !ok {
		return def
	}
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	}
	if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
		return n != 0
	}
	return def
}

// envDuration 读取时长环境变量（如 60s / 2m）；非法值回落到默认值。
func envDuration(key string, def time.Duration) time.Duration {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	parsed, err := time.ParseDuration(v)
	if err != nil || parsed <= 0 {
		return def
	}
	return parsed
}
