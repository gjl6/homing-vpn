package daemon

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func newTestRunner() *Runner {
	return &Runner{rebuildCh: make(chan rebuildRequest, 4)}
}

// fixedSig 返回一个固定网络签名的注入函数。
func fixedSig(route, addr string, hasDefault bool) func() (string, string, bool, bool) {
	return func() (string, string, bool, bool) { return route, addr, hasDefault, true }
}

func hasEvent(r *Runner, needle string) bool {
	for _, e := range r.events {
		if strings.Contains(e, needle) {
			return true
		}
	}
	return false
}

func countEvents(r *Runner, needle string) int {
	n := 0
	for _, e := range r.events {
		if strings.Contains(e, needle) {
			n++
		}
	}
	return n
}

func TestNormalizeIPLinesStripsTunnelAndVolatileFields(t *testing.T) {
	routeOut := "default via 192.168.1.1 dev eth0\n" +
		"default via 10.8.0.1 dev homing0 table 51820\n"
	addrOut := "2: eth0    inet 192.168.1.2/24 brd 192.168.1.255 scope global dynamic eth0\\       valid_lft 86390sec preferred_lft 86390sec\n" +
		"3: homing0    inet 10.8.0.2/32 scope global homing0\\       valid_lft forever preferred_lft forever\n" +
		"4: eth0    inet6 2409:8a55::1/64 scope global dynamic mngtmpaddr eth0\\       " +
		"valid_lft 74332sec preferred_lft 14255sec\n"

	routeSig := normalizeIPLines(routeOut, "homing0")
	addrSig := normalizeIPLines(addrOut, "homing0")

	if strings.Contains(routeSig, "homing0") {
		t.Fatalf("默认路由签名不应包含隧道接口: %q", routeSig)
	}
	if strings.Contains(addrSig, "homing0") {
		t.Fatalf("地址签名不应包含隧道接口: %q", addrSig)
	}
	for _, volatile := range []string{"valid_lft", "preferred_lft", "expires"} {
		if strings.Contains(addrSig, volatile) {
			t.Fatalf("地址签名不应包含易变字段 %s: %q", volatile, addrSig)
		}
	}
	if !strings.Contains(routeSig, "default via 192.168.1.1 dev eth0") {
		t.Fatalf("默认路由签名丢失: %q", routeSig)
	}
}

func TestNormalizeIPLinesIgnoresLifetimeCountdown(t *testing.T) {
	mk := func(v4Life, v6Life, prefLife string) string {
		return "2: eth0    inet 192.168.1.2/24 scope global dynamic eth0\\       valid_lft " + v4Life + "sec preferred_lft " + v4Life + "sec\n" +
			"2: eth0    inet6 2409::1/64 scope global dynamic eth0\\       valid_lft " + v6Life + "sec preferred_lft " + prefLife + "sec\n"
	}
	first := normalizeIPLines(mk("86390", "74332", "14255"), "homing0")
	second := normalizeIPLines(mk("12", "8", "5"), "homing0")
	if first != second {
		t.Fatalf("租期倒计时不应改变签名:\nfirst  = %q\nsecond = %q", first, second)
	}
}

func TestNormalizeIPLinesStableAcrossOrdering(t *testing.T) {
	a := "2: eth0    inet 10.0.0.2/24 scope global eth0\n" +
		"2: eth0    inet6 fe80::2/64 scope global eth0\n"
	b := "2: eth0    inet6 fe80::2/64 scope global eth0\n" +
		"2: eth0    inet 10.0.0.2/24 scope global eth0\n"
	if normalizeIPLines(a, "homing0") != normalizeIPLines(b, "homing0") {
		t.Fatalf("ip 输出顺序不应改变签名")
	}
}

func TestSignatureFromOutputsDefaultRoute(t *testing.T) {
	routeSig, addrSig, hasDefault := signatureFromOutputs(
		"default via 172.17.0.1 dev eth0\n",
		"2: eth0    inet 172.17.0.2/16 scope global eth0\n",
	)
	if !hasDefault {
		t.Fatalf("有默认路由时 hasDefault 应为 true")
	}
	if routeSig == "" || addrSig == "" {
		t.Fatalf("签名不应为空: route=%q addr=%q", routeSig, addrSig)
	}

	// 没有默认路由（断网）：hasDefault=false，签名变化由调用方决定是否等待
	_, _, hasDefault = signatureFromOutputs("", "2: eth0    inet 172.17.0.2/16 scope global eth0\n")
	if hasDefault {
		t.Fatalf("没有默认路由时 hasDefault 应为 false")
	}
}

func TestSignatureChangesOnRouteOrAddrChange(t *testing.T) {
	baseRoute := "default via 172.17.0.1 dev eth0"
	baseAddr := "2: eth0    inet 172.17.0.2/16 scope global eth0"
	newRoute := "default via 172.17.0.1 dev eth0 metric 100"

	oldRoute, oldAddr, _ := signatureFromOutputs(baseRoute, baseAddr)
	// 只改默认路由（模拟换网）：签名变化
	route2, addr2, _ := signatureFromOutputs(newRoute, baseAddr)
	if route2 == oldRoute || addr2 != oldAddr {
		t.Fatalf("默认路由变化应只影响路由签名")
	}
	if got := describeNetworkChange(oldRoute, oldAddr, route2, addr2); got != "默认路由变化" {
		t.Fatalf("换网原因 = %q，期望「默认路由变化」", got)
	}
	// 只改地址（模拟 DHCP 换地址）
	addrAddr := "2: eth0    inet 192.168.9.22/24 scope global eth0"
	route3, addr3, _ := signatureFromOutputs(baseRoute, addrAddr)
	if got := describeNetworkChange(oldRoute, oldAddr, route3, addr3); got != "接口地址变化" {
		t.Fatalf("换网原因 = %q，期望「接口地址变化」", got)
	}
	// 两者都变
	if got := describeNetworkChange(oldRoute, oldAddr, route2, addr3); got != "默认路由变化、接口地址变化" {
		t.Fatalf("换网原因 = %q", got)
	}
}

func TestCheckNetworkChangeBaselineDoesNotRebuild(t *testing.T) {
	r := newTestRunner()
	r.networkSigFn = fixedSig("default via 10.0.0.1 dev eth0",
		"2: eth0    inet 10.0.0.2/24 scope global eth0", true)
	calls := 0
	r.rebuildFn = func(string) error { calls++; return nil }

	r.checkNetworkChange(time.Unix(1700000000, 0))

	if calls != 0 {
		t.Fatalf("启动首次记录基线不应重建（calls=%d）", calls)
	}
	if !r.netSigReady {
		t.Fatalf("基线记录后 netSigReady 应为 true")
	}
	if !hasEvent(r, "网络签名基线") {
		t.Fatalf("没有记录基线事件: %v", r.events)
	}
}

func TestCheckNetworkChangeDebounceAndMinGap(t *testing.T) {
	r := newTestRunner()
	curRoute := "default via 10.0.0.1 dev eth0"
	curAddr := "2: eth0    inet 10.0.0.2/24 scope global eth0"
	r.networkSigFn = func() (string, string, bool, bool) { return curRoute, curAddr, true, true }
	var reasons []string
	fakeNow := time.Unix(1700000000, 0)
	r.rebuildFn = func(reason string) error {
		reasons = append(reasons, reason)
		r.netLastRebuild = fakeNow // 模拟 rebuildTunnel 记录重建时刻
		return nil
	}
	step := func(at time.Duration) {
		fakeNow = time.Unix(1700000000, 0).Add(at)
		r.checkNetworkChange(fakeNow)
	}

	step(0) // 基线
	if len(reasons) != 0 {
		t.Fatalf("基线不应重建: %v", reasons)
	}

	// 换网：默认路由加了 metric
	curRoute = "default via 10.0.0.1 dev eth0 metric 100"
	step(2 * time.Second) // 检测到变化，进入 2s 防抖
	if len(reasons) != 0 {
		t.Fatalf("防抖期间不应重建: %v", reasons)
	}
	step(3 * time.Second) // 距变化仅 1s，仍应等待
	if len(reasons) != 0 {
		t.Fatalf("防抖未满不应重建: %v", reasons)
	}
	step(4 * time.Second) // 稳定满 2s -> 重建一次
	if len(reasons) != 1 || reasons[0] != "默认路由变化" {
		t.Fatalf("期望按「默认路由变化」重建一次，实际: %v", reasons)
	}
	if !hasEvent(r, "检测到换网（默认路由变化），重建隧道") {
		t.Fatalf("缺少换网事件: %v", r.events)
	}
	if r.netRouteSig != curRoute {
		t.Fatalf("重建后基线未更新: %q", r.netRouteSig)
	}

	// 再次换网但离上次重建不足 10s：保持待定，先不重建
	curRoute = "default via 10.0.0.1 dev eth0 metric 200"
	step(5 * time.Second) // 检测到变化
	step(7 * time.Second) // 防抖已满，但距上次重建仅 3s
	if len(reasons) != 1 {
		t.Fatalf("最小间隔内不应重建: %v", reasons)
	}
	step(14 * time.Second) // 距上次重建 10s -> 重建
	if len(reasons) != 2 {
		t.Fatalf("最小间隔满足后应重建: %v", reasons)
	}
}

func TestCheckNetworkChangeContinuousFlappingResetsDebounce(t *testing.T) {
	r := newTestRunner()
	curRoute := "default via 10.0.0.1 dev eth0"
	r.networkSigFn = func() (string, string, bool, bool) {
		return curRoute, "2: eth0    inet 10.0.0.2/24 scope global eth0", true, true
	}
	var reasons []string
	fakeNow := time.Unix(1700000000, 0)
	r.rebuildFn = func(reason string) error {
		reasons = append(reasons, reason)
		r.netLastRebuild = fakeNow
		return nil
	}
	step := func(at time.Duration) {
		fakeNow = time.Unix(1700000000, 0).Add(at)
		r.checkNetworkChange(fakeNow)
	}

	step(0) // 基线
	curRoute = "default via 10.0.0.1 dev eth0 metric 100"
	step(2 * time.Second) // 第一次变化，开始防抖
	curRoute = "default via 10.0.0.1 dev eth0 metric 200"
	step(3 * time.Second) // 又变：2s 计时重置
	step(4 * time.Second) // 距最后一次变化 1s：不应重建
	if len(reasons) != 0 {
		t.Fatalf("网络连续抖动时不应提前重建: %v", reasons)
	}
	step(5 * time.Second) // 距最后一次变化满 2s：重建一次
	if len(reasons) != 1 {
		t.Fatalf("抖动稳定后应只重建一次: %v", reasons)
	}
}

func TestCheckNetworkChangeCancelsPendingWhenSignatureRestored(t *testing.T) {
	r := newTestRunner()
	curRoute := "default via 10.0.0.1 dev eth0"
	r.networkSigFn = func() (string, string, bool, bool) {
		return curRoute, "2: eth0    inet 10.0.0.2/24 scope global eth0", true, true
	}
	var reasons []string
	r.rebuildFn = func(reason string) error { reasons = append(reasons, reason); return nil }
	base := time.Unix(1700000000, 0)
	r.checkNetworkChange(base) // 基线
	curRoute = "default via 10.0.0.1 dev eth0 metric 100"
	r.checkNetworkChange(base.Add(2 * time.Second)) // 变化进入防抖
	curRoute = "default via 10.0.0.1 dev eth0"      // 抖动后恢复原样
	r.checkNetworkChange(base.Add(4 * time.Second)) // 取消待定
	r.checkNetworkChange(base.Add(8 * time.Second))
	if len(reasons) != 0 {
		t.Fatalf("网络抖动后恢复原签名不应重建: %v", reasons)
	}
}

func TestCheckNetworkChangeWaitsWithoutDefaultRoute(t *testing.T) {
	r := newTestRunner()
	hasDefault := true
	r.networkSigFn = func() (string, string, bool, bool) {
		if !hasDefault {
			return "", "", false, true
		}
		return "default via 10.0.0.1 dev eth0", "2: eth0    inet 10.0.0.2/24 scope global eth0", true, true
	}
	var reasons []string
	r.rebuildFn = func(reason string) error { reasons = append(reasons, reason); return nil }
	base := time.Unix(1700000000, 0)
	r.checkNetworkChange(base) // 基线
	hasDefault = false
	r.checkNetworkChange(base.Add(2 * time.Second))
	r.checkNetworkChange(base.Add(4 * time.Second))
	if len(reasons) != 0 {
		t.Fatalf("没有默认路由时应等待而不是重建: %v", reasons)
	}
	if countEvents(r, "没有默认路由") != 1 {
		t.Fatalf("「没有默认路由」应只记一次: %v", r.events)
	}
}

func TestCheckNetworkChangeRetriesAfterFailure(t *testing.T) {
	r := newTestRunner()
	r.networkSigFn = fixedSig("default via 10.0.0.1 dev eth0",
		"2: eth0    inet 10.0.0.2/24 scope global eth0", true)
	base := time.Unix(1700000000, 0)
	r.checkNetworkChange(base) // 基线
	var reasons []string
	r.rebuildFn = func(reason string) error { reasons = append(reasons, reason); return nil }

	// 模拟上一次换网重建失败：checkNetworkChange 只负责到点派发重试
	r.netRetryAt = base.Add(5 * time.Second)
	r.checkNetworkChange(base.Add(3 * time.Second))
	if len(reasons) != 0 {
		t.Fatalf("重试时间未到不应重建: %v", reasons)
	}
	r.checkNetworkChange(base.Add(6 * time.Second))
	if len(reasons) != 1 || reasons[0] != "上次重建未成功，重试" {
		t.Fatalf("到点应派发重试，实际: %v", reasons)
	}
}

func TestPerformRebuildManual(t *testing.T) {
	r := newTestRunner()
	var reasons []string
	r.rebuildFn = func(reason string) error { reasons = append(reasons, reason); return nil }
	if err := r.performRebuild(""); err != nil {
		t.Fatalf("手动重建不应失败: %v", err)
	}
	if len(reasons) != 1 || reasons[0] != "手动强制重建" {
		t.Fatalf("手动重建 reason = %v", reasons)
	}
	if !hasEvent(r, "收到手动强制重建请求") {
		t.Fatalf("缺少手动重建事件: %v", r.events)
	}

	r.rebuildFn = func(string) error { return errors.New("boom") }
	err := r.performRebuild("手动强制重建")
	if err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("重建失败应返回错误: %v", err)
	}
}
