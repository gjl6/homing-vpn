//go:build windows

package daemon

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"homing/client-win/internal/discovery"
	"homing/client-win/internal/profile"
	"homing/client-win/internal/tunnel"
)

const testPrivateKey = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="
const testPublicKey = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg="
const testPublicKey2 = "HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw="

// fakeTunnel 模拟 tunnel.Tunnel。
type fakeTunnel struct {
	mu        sync.Mutex
	status    tunnel.Status
	downCalls int
	setCalls  []string
	setErr    error
	kind      string
}

func newFakeTunnel() *fakeTunnel {
	return &fakeTunnel{
		kind: "fake",
		status: tunnel.Status{
			Running:             true,
			Backend:             "fake",
			Iface:               "Homing",
			Endpoint:            "203.0.113.10:9612",
			HandshakeAgeSeconds: -1,
		},
	}
}

func (f *fakeTunnel) Status() tunnel.Status {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.status
}

func (f *fakeTunnel) SetEndpoint(hostport string, peerIndex int) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.setErr != nil {
		return "", f.setErr
	}
	f.setCalls = append(f.setCalls, hostport)
	f.status.Endpoint = hostport
	return hostport, nil
}

func (f *fakeTunnel) Down() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.downCalls++
	f.status.Running = false
	return nil
}

func (f *fakeTunnel) Kind() string { return f.kind }

func (f *fakeTunnel) setHandshake(unix int64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.status.LatestHandshakeUnix = unix
	if unix > 0 {
		f.status.HandshakeAgeSeconds = int(time.Since(time.Unix(unix, 0)).Seconds())
		if f.status.HandshakeAgeSeconds < 0 {
			f.status.HandshakeAgeSeconds = 0
		}
	} else {
		f.status.HandshakeAgeSeconds = -1
	}
}

func (f *fakeTunnel) setStatusEndpoint(ep string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.status.Endpoint = ep
}

func (f *fakeTunnel) setCallsCopy() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string{}, f.setCalls...)
}

// harness 测试夹具。
type harness struct {
	t       *testing.T
	r       *Runner
	now     time.Time
	tunnels []*fakeTunnel
	netSig  string
	netDef  bool
	netOK   bool
	discRes discovery.Result
	discN   int
	hasV6   bool
	logs    []string
	probeOK bool
}

func newHarness(t *testing.T, rawProfile string) *harness {
	t.Helper()
	p, err := profile.Parse([]byte(rawProfile))
	if err != nil {
		t.Fatalf("profile: %v", err)
	}
	h := &harness{t: t, now: time.Unix(1700000000, 0), netOK: true, netDef: true, netSig: "net-A"}
	deps := Deps{
		Up: func(p *profile.Profile) (Tunnel, error) {
			ft := newFakeTunnel()
			h.tunnels = append(h.tunnels, ft)
			return ft, nil
		},
		Discover: func(p *profile.Profile) discovery.Result {
			h.discN++
			return h.discRes
		},
		HasIPv6: func() bool { return h.hasV6 },
		NetSignature: func() (string, bool, bool) {
			return h.netSig, h.netDef, h.netOK
		},
		Probe:        func(host string, port int, timeout time.Duration) bool { return h.probeOK },
		Logf:         func(line string) { h.logs = append(h.logs, line) },
		Now:          func() time.Time { return h.now },
		RebuildDelay: time.Nanosecond,
	}
	h.r = New(deps)
	h.r.p = p
	return h
}

func (h *harness) connect() {
	h.t.Helper()
	if err := h.r.connectNow(h.r.p); err != nil {
		h.t.Fatalf("connectNow: %v", err)
	}
}

func (h *harness) probe(ok bool) {
	h.r.onProbeResult(probeResult{ok: ok, seq: h.r.probeSeq}, h.now)
}

func (h *harness) tick() {
	h.r.tickAt(h.now)
}

func (h *harness) advance(d time.Duration) {
	h.now = h.now.Add(d)
}

func (h *harness) lastTunnel() *fakeTunnel {
	h.t.Helper()
	if len(h.tunnels) == 0 {
		h.t.Fatal("no tunnel created")
	}
	return h.tunnels[len(h.tunnels)-1]
}

// recvDisc 等待异步公告板结果（测试里 Discover 立即返回）。
func (h *harness) recvDisc() discResult {
	h.t.Helper()
	select {
	case dr := <-h.r.discCh:
		return dr
	case <-time.After(2 * time.Second):
		h.t.Fatal("timeout waiting for discovery result")
		return discResult{}
	}
}

const profileSingle = `{
  "format":"homing-profile/1","name":"测试配置",
  "privateKey":"` + testPrivateKey + `",
  "addresses":["10.8.0.5/32"],"mtu":1420,"dns":["10.8.0.1"],
  "peers":[{"publicKey":"` + testPublicKey + `","allowedIps":["0.0.0.0/0"],"endpoint":"203.0.113.10:9612","persistentKeepalive":25}],
  "discovery":{"enabled":false},
  "probe":{"enabled":true,"interval":10,"idleInterval":30,"idleAfter":5,"failures":1,"timeoutMs":300,"recoveryInterval":2,"softGrace":10,"host":"10.8.0.1","port":51824}
}`

const profileDiscovery = `{
  "format":"homing-profile/1","name":"公告板配置",
  "privateKey":"` + testPrivateKey + `",
  "addresses":["10.8.0.5/32"],"mtu":1420,
  "peers":[{"publicKey":"` + testPublicKey + `","allowedIps":["0.0.0.0/0"],"endpoint":"203.0.113.10:9612"}],
  "discovery":{"enabled":true,"record":"vpn.example.com","autoFollow":true,"preferred":"auto","interval":30},
  "probe":{"enabled":true,"interval":10,"idleInterval":30,"idleAfter":5,"failures":1,"timeoutMs":300,"recoveryInterval":2,"softGrace":10,"host":"10.8.0.1","port":51824}
}`

const profileTwoEndpoints = `{
  "format":"homing-profile/1","name":"双端点",
  "privateKey":"` + testPrivateKey + `",
  "addresses":["10.8.0.5/32"],"mtu":1420,
  "peers":[{"publicKey":"` + testPublicKey + `","allowedIps":["0.0.0.0/0"],"endpoint":"203.0.113.10:9612"}],
  "endpoints":["203.0.113.10:9612","198.51.100.7:51830"],
  "discovery":{"enabled":false},
  "probe":{"enabled":false,"interval":10,"idleInterval":30,"idleAfter":5,"failures":1,"timeoutMs":300,"recoveryInterval":2,"softGrace":10,"host":"10.8.0.1","port":51824}
}`

func TestConnectDisconnect(t *testing.T) {
	h := newHarness(t, profileSingle)
	h.connect()
	if len(h.tunnels) != 1 {
		t.Fatalf("up calls = %d", len(h.tunnels))
	}
	st := h.r.Snapshot()
	if !st.Connected || st.ProfileName != "测试配置" {
		t.Fatalf("snapshot = %+v", st)
	}
	if st.Endpoint != "203.0.113.10:9612" {
		t.Errorf("endpoint = %q", st.Endpoint)
	}
	if err := h.r.disconnectNow(); err != nil {
		t.Fatalf("disconnect: %v", err)
	}
	if h.tunnels[0].downCalls != 1 {
		t.Errorf("down calls = %d", h.tunnels[0].downCalls)
	}
	if h.r.Snapshot().Connected {
		t.Error("should be disconnected")
	}
	// 幂等：再次断开不报错
	if err := h.r.disconnectNow(); err != nil {
		t.Fatalf("second disconnect: %v", err)
	}
}

func TestProbeFailureBeforeEverSucceededDoesNotSuspect(t *testing.T) {
	h := newHarness(t, profileSingle)
	h.connect()
	h.advance(20 * time.Second)
	for i := 0; i < 3; i++ {
		h.probe(false)
	}
	if h.r.suspectStage != 0 {
		t.Fatalf("suspect stage = %d (probe never succeeded, should fall back to handshake)", h.r.suspectStage)
	}
}

func TestProbeSuspectAndRecovery(t *testing.T) {
	h := newHarness(t, profileSingle)
	h.connect()
	h.advance(2 * time.Second)
	h.probe(true) // 先成功一次
	if !h.r.probeEverSucceeded {
		t.Fatal("probe should have succeeded")
	}
	h.advance(10 * time.Second)
	h.probe(false)
	if h.r.suspectStage != 1 {
		t.Fatalf("suspect stage = %d, want 1", h.r.suspectStage)
	}
	// 探针恢复 → 清除疑似
	h.advance(2 * time.Second)
	h.probe(true)
	if h.r.suspectStage != 0 {
		t.Fatalf("suspect stage = %d after recovery, want 0", h.r.suspectStage)
	}
}

func TestSuspectGraceShrinksAfterNetworkChange(t *testing.T) {
	h := newHarness(t, profileSingle)
	// 默认 SoftGrace=30s；换网后 3 分钟内应缩短为 12s。
	h.r.p.Probe.SoftGrace = 30
	h.connect()
	h.advance(10 * time.Second)
	h.probe(true)
	h.r.netLastChange = h.now.Add(-1 * time.Minute) // 1 分钟前换过网（3 分钟窗口内）
	h.advance(10 * time.Second)
	h.probe(false)
	if h.r.suspectStage != 1 {
		t.Fatalf("suspect stage = %d", h.r.suspectStage)
	}
	grace := h.r.suspectDeadline.Sub(h.now)
	if grace != netSuspectGrace {
		t.Errorf("grace = %v, want %v", grace, netSuspectGrace)
	}
}

func TestSuspectAdvanceSwitchesEndpointThenRecovers(t *testing.T) {
	// 有备用端点：阶段 1 宽限到期 → 切端点（不拆隧道），健康状态重置。
	h := newHarness(t, profileTwoEndpoints)
	h.connect()
	tun := h.lastTunnel()
	h.advance(10 * time.Second)
	h.r.probeCfg.Enabled = true
	h.r.probeEverSucceeded = true
	h.probe(false)
	if h.r.suspectStage != 1 {
		t.Fatalf("suspect stage = %d", h.r.suspectStage)
	}
	h.advance(11 * time.Second)
	h.tick()
	if len(tun.setCallsCopy()) == 0 {
		t.Fatal("expected endpoint switch at suspect stage 1")
	}
	if h.r.suspectStage != 0 {
		t.Errorf("suspect should be cleared after endpoint switch (stage=%d)", h.r.suspectStage)
	}
	if len(h.tunnels) != 1 {
		t.Errorf("should not rebuild when an alternate endpoint exists, up calls = %d", len(h.tunnels))
	}
}

func TestSuspectSoftRebuildWithoutAlternate(t *testing.T) {
	// 没有备用端点：阶段 1 宽限到期 → 软重建一次。
	h := newHarness(t, profileSingle)
	h.connect()
	h.advance(10 * time.Second)
	h.probe(true)
	h.advance(10 * time.Second)
	h.probe(false)
	if h.r.suspectStage != 1 {
		t.Fatalf("suspect stage = %d", h.r.suspectStage)
	}
	h.advance(11 * time.Second)
	h.tick()
	if len(h.tunnels) != 2 {
		t.Fatalf("expected soft rebuild without alternate endpoint, up calls = %d", len(h.tunnels))
	}
	if h.r.suspectStage != 0 {
		t.Errorf("suspect should be cleared after rebuild, stage = %d", h.r.suspectStage)
	}
}

func TestNetworkChangeDebounceAndRebuild(t *testing.T) {
	h := newHarness(t, profileSingle)
	h.connect()
	if len(h.tunnels) != 1 {
		t.Fatal("connect failed")
	}
	h.netSig = "net-B"
	h.advance(2 * time.Second)
	h.tick()
	if len(h.tunnels) != 1 {
		t.Fatalf("rebuild happened before debounce finished, up calls = %d", len(h.tunnels))
	}
	if h.r.netPendingAt.IsZero() {
		t.Fatal("pending rebuild should be recorded")
	}
	h.advance(2 * time.Second)
	h.tick()
	if len(h.tunnels) != 2 {
		t.Fatalf("expected rebuild after debounce, up calls = %d", len(h.tunnels))
	}
	if h.r.netLastChange.IsZero() {
		t.Error("netLastChange should be recorded")
	}
	if h.r.rebuildWatchAt.IsZero() {
		t.Error("watchdog should be armed after network rebuild")
	}
}

func TestNetworkChangeCancelledWhenSignatureReturns(t *testing.T) {
	h := newHarness(t, profileSingle)
	h.connect()
	h.netSig = "net-B"
	h.advance(2 * time.Second)
	h.tick()
	h.netSig = "net-A" // 抖动恢复
	h.advance(2 * time.Second)
	h.tick()
	// 再等一个 tick 也不应重建
	h.advance(2 * time.Second)
	h.tick()
	if len(h.tunnels) != 1 {
		t.Fatalf("should not rebuild after signature recovered, up calls = %d", len(h.tunnels))
	}
}

func TestNetworkChangeIgnoredWithoutDefaultRoute(t *testing.T) {
	h := newHarness(t, profileSingle)
	h.connect()
	h.netSig = "net-B"
	h.netDef = false
	h.r.netSigReady = false // 模拟重新采集
	h.advance(2 * time.Second)
	h.tick()
	h.advance(2 * time.Second)
	h.tick()
	if len(h.tunnels) != 1 {
		t.Fatalf("should not rebuild without default route, up calls = %d", len(h.tunnels))
	}
	if !h.r.netNoRouteLogged {
		t.Error("should log no-default-route warning")
	}
}

func TestRebuildWatchdogRetriesTwiceThenStops(t *testing.T) {
	h := newHarness(t, profileSingle)
	h.connect()
	h.netSig = "net-B"
	h.advance(2 * time.Second)
	h.tick()
	h.advance(2 * time.Second)
	h.tick()
	if len(h.tunnels) != 2 {
		t.Fatalf("network rebuild expected, up calls = %d", len(h.tunnels))
	}
	// 重建后 12s 无握手 → 自动再重建，最多 2 次
	base := len(h.tunnels)
	for i := 0; i < 2; i++ {
		h.advance(rebuildNoHandshake + time.Second)
		h.tick()
		if len(h.tunnels) != base+i+1 {
			t.Fatalf("watchdog retry %d: up calls = %d, want %d", i+1, len(h.tunnels), base+i+1)
		}
	}
	// 第 3 次不再重建
	h.advance(rebuildNoHandshake + time.Second)
	h.tick()
	if len(h.tunnels) != base+2 {
		t.Fatalf("watchdog should stop after 2 retries, up calls = %d", len(h.tunnels))
	}
	if h.r.rebuildWatchAt != (time.Time{}) {
		t.Error("watchdog should be disarmed")
	}
}

func TestWatchdogClearedByHandshake(t *testing.T) {
	h := newHarness(t, profileSingle)
	h.connect()
	h.netSig = "net-B"
	h.advance(2 * time.Second)
	h.tick()
	h.advance(2 * time.Second)
	h.tick()
	if len(h.tunnels) != 2 {
		t.Fatal("network rebuild expected")
	}
	tun := h.lastTunnel()
	tun.setHandshake(h.now.Unix())
	h.advance(rebuildNoHandshake + time.Second)
	h.tick()
	if len(h.tunnels) != 2 {
		t.Fatalf("watchdog should be cleared by handshake, up calls = %d", len(h.tunnels))
	}
	if h.r.rebuildWatchAt != (time.Time{}) {
		t.Error("watchdog should be disarmed after handshake")
	}
}

func TestForceRebuildRequiresConnection(t *testing.T) {
	h := newHarness(t, profileSingle)
	if err := h.r.forceRebuildNow(""); err == nil {
		t.Fatal("force rebuild should fail when disconnected")
	}
}

func TestForceRebuildKeepsConnected(t *testing.T) {
	h := newHarness(t, profileSingle)
	h.connect()
	if err := h.r.forceRebuildNow("测试"); err != nil {
		t.Fatalf("force rebuild: %v", err)
	}
	if len(h.tunnels) != 2 {
		t.Fatalf("up calls = %d", len(h.tunnels))
	}
	st := h.r.Snapshot()
	if !st.Connected {
		t.Error("should stay connected after force rebuild")
	}
	if !h.r.rebuildWatchAt.IsZero() {
		t.Error("manual rebuild should not arm watchdog")
	}
}

func TestDiscoveryAutoFollow(t *testing.T) {
	h := newHarness(t, profileDiscovery)
	h.connect()
	h.discRes = discovery.Result{
		Record: "vpn.example.com", V4: "198.51.100.99:9612", TS: "ts", Source: "192.168.1.1:53",
	}
	// 连接 3s 后触发首次公告板查询
	h.advance(4 * time.Second)
	h.tick()
	dr := h.recvDisc()
	h.r.onDiscoveryResult(dr, h.now)
	calls := h.lastTunnel().setCallsCopy()
	if len(calls) != 1 || calls[0] != "198.51.100.99:9612" {
		t.Fatalf("set endpoint calls = %v", calls)
	}
	st := h.r.Snapshot()
	if st.Discovery.V4 != "198.51.100.99:9612" || st.Discovery.LastErr != "" {
		t.Errorf("discovery status = %+v", st.Discovery)
	}
}

func TestCandidateRotationWithoutProbe(t *testing.T) {
	h := newHarness(t, profileTwoEndpoints)
	h.connect()
	tun := h.lastTunnel()
	h.r.connectStart = h.now.Add(-30 * time.Second)
	h.r.lastProbe = h.now.Add(-20 * time.Second)
	h.tick()
	calls := tun.setCallsCopy()
	if len(calls) == 0 {
		t.Fatal("expected candidate rotation")
	}
	if calls[0] != "198.51.100.7:51830" {
		t.Errorf("rotated to %q", calls[0])
	}
}

func TestProbeModesAndStatus(t *testing.T) {
	h := newHarness(t, profileSingle)
	h.connect()
	if got := h.r.Snapshot().Probe.State; got != "active" {
		t.Errorf("probe state = %q", got)
	}
	// 空闲：强制把活跃窗口与流量时间推到过去
	h.r.activeForceUntil = h.now.Add(-time.Minute)
	h.r.lastTrafficAt = h.now.Add(-time.Minute)
	h.tick()
	if got := h.r.Snapshot().Probe.State; got != "idle" {
		t.Errorf("probe state = %q, want idle", got)
	}
	// 疑似状态
	h.r.suspectStage = 1
	h.tick()
	st := h.r.Snapshot()
	if st.Probe.State != "suspect" || st.Probe.Note == "" {
		t.Errorf("probe = %+v", st.Probe)
	}
}

func TestEventsRecorded(t *testing.T) {
	h := newHarness(t, profileSingle)
	h.connect()
	h.advance(10 * time.Second)
	h.tick()
	st := h.r.Snapshot()
	if len(st.Events) == 0 {
		t.Fatal("events should not be empty")
	}
	joined := strings.Join(st.Events, "\n")
	for _, want := range []string{"正在连接配置", "已连接"} {
		if !strings.Contains(joined, want) {
			t.Errorf("events missing %q:\n%s", want, joined)
		}
	}
	if len(h.logs) == 0 {
		t.Error("Logf should be called")
	}
}

func TestRebuildFailureSchedulesRetry(t *testing.T) {
	h := newHarness(t, profileSingle)
	// 第一次 Up 成功，之后失败
	h.connect()
	h.r.deps.Up = func(p *profile.Profile) (Tunnel, error) {
		return nil, fmt.Errorf("模拟建隧道失败")
	}
	h.netSig = "net-B"
	h.advance(2 * time.Second)
	h.tick()
	h.advance(2 * time.Second)
	h.tick()
	if !h.r.pendingRebuild {
		t.Fatal("rebuild failure should be recorded for retry")
	}
	if h.r.netRetryAt.IsZero() {
		t.Fatal("retry time should be set")
	}
	// 到点重试（仍然失败）→ 继续 pending
	h.advance(netRebuildRetry + time.Second)
	h.tick()
	if !h.r.pendingRebuild {
		t.Fatal("failed retry should keep pending")
	}
	// 恢复成功后 pending 清除
	h.r.deps.Up = func(p *profile.Profile) (Tunnel, error) {
		ft := newFakeTunnel()
		h.tunnels = append(h.tunnels, ft)
		return ft, nil
	}
	h.advance(netRebuildRetry + time.Second)
	h.tick()
	if h.r.pendingRebuild {
		t.Fatal("pending should be cleared after successful retry")
	}
}

func TestShutdownCleansTunnel(t *testing.T) {
	h := newHarness(t, profileSingle)
	h.connect()
	h.r.shutdown()
	if h.tunnels[0].downCalls != 1 {
		t.Errorf("shutdown should tear down tunnel, down calls = %d", h.tunnels[0].downCalls)
	}
	if h.r.Snapshot().Connected {
		t.Error("should be disconnected after shutdown")
	}
}

// TestRunLoopCommands 验证主循环的命令通道 / Stop 流程（不依赖真实网络）。
func TestRunLoopCommands(t *testing.T) {
	h := newHarness(t, profileSingle)
	done := make(chan struct{})
	go func() {
		h.r.Run()
		close(done)
	}()
	if err := h.r.Connect(h.r.p); err != nil {
		t.Fatalf("Connect via command channel: %v", err)
	}
	if !h.r.Snapshot().Connected {
		t.Fatal("should be connected")
	}
	if err := h.r.ForceRebuild(); err != nil {
		t.Fatalf("ForceRebuild via command channel: %v", err)
	}
	if len(h.tunnels) != 2 {
		t.Fatalf("force rebuild should recreate tunnel, up calls = %d", len(h.tunnels))
	}
	if err := h.r.Disconnect(); err != nil {
		t.Fatalf("Disconnect via command channel: %v", err)
	}
	if h.r.Snapshot().Connected {
		t.Fatal("should be disconnected")
	}
	h.r.Stop()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Run loop did not stop")
	}
	// Stop 可重复调用（幂等）。
	h.r.Stop()
}

// TestConnectFailureViaLoop 验证连接失败会返回错误且状态干净。
func TestConnectFailureViaLoop(t *testing.T) {
	h := newHarness(t, profileSingle)
	h.r.deps.Up = func(p *profile.Profile) (Tunnel, error) {
		return nil, fmt.Errorf("模拟失败")
	}
	err := h.r.connectNow(h.r.p)
	if err == nil {
		t.Fatal("expected connect error")
	}
	st := h.r.Snapshot()
	if st.Connected || st.Connecting {
		t.Fatalf("status = %+v", st)
	}
	if !strings.Contains(st.LastError, "模拟失败") {
		t.Errorf("last error = %q", st.LastError)
	}
}
