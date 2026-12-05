package netcfg

import (
	"net"
	"reflect"
	"strings"
	"testing"

	"homing/client-win/internal/profile"
)

const testPrivateKey = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="
const testPublicKey = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg="

func testProfile(t *testing.T) *profile.Profile {
	t.Helper()
	p, err := profile.Parse([]byte(`{
	  "privateKey": "` + testPrivateKey + `",
	  "addresses": ["10.8.0.5/32", "fdcc:ad94:bacf:61a4::cafe:5/128"],
	  "mtu": 1420,
	  "dns": ["192.168.1.1"],
	  "peers": [{"publicKey": "` + testPublicKey + `", "allowedIps": ["0.0.0.0/0","::/0"],
	             "endpoint": "203.0.113.10:9612", "persistentKeepalive": 25}]
	}`))
	if err != nil {
		t.Fatalf("profile: %v", err)
	}
	return p
}

func argsOf(plan []Cmd) []string {
	out := make([]string, 0, len(plan))
	for _, c := range plan {
		out = append(out, strings.Join(append([]string{c.Name}, c.Args...), " "))
	}
	return out
}

func TestBuildPlanSetupOrder(t *testing.T) {
	p := testProfile(t)
	plan := BuildPlan(Request{
		Iface:   "Homing",
		Profile: p,
		Endpoints: []EndpointRoute{
			{IP: net.ParseIP("203.0.113.10").To4(), Interface: "以太网", NextHop: net.ParseIP("192.168.1.1")},
		},
	})
	got := argsOf(plan.Setup)
	want := []string{
		"netsh interface ipv4 add address name=Homing address=10.8.0.5/32 store=active",
		"netsh interface ipv6 add address interface=Homing address=fdcc:ad94:bacf:61a4::cafe:5/128 store=active",
		"netsh interface ipv4 set subinterface interface=Homing mtu=1420 store=active",
		"netsh interface ipv6 set subinterface interface=Homing mtu=1420 store=active",
		"netsh interface ipv4 set interface interface=Homing metric=1 store=active",
		"netsh interface ipv6 set interface interface=Homing metric=1 store=active",
		"netsh interface ipv4 add route prefix=203.0.113.10/32 interface=以太网 nexthop=192.168.1.1 metric=1 store=active",
		"netsh interface ipv4 add route prefix=0.0.0.0/0 interface=Homing metric=1 store=active",
		"netsh interface ipv6 add route prefix=::/0 interface=Homing metric=1 store=active",
		"netsh interface ipv4 set dnsservers name=Homing source=static address=192.168.1.1 register=primary validate=no",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("setup commands mismatch:\n got:\n  %s\nwant:\n  %s",
			strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
	// 双栈配置：IPv4 地址与默认路由是致命命令；IPv6 都是「尽力而为」（系统可能禁用 IPv6）。
	if !plan.Setup[0].Critical || !plan.Setup[7].Critical {
		t.Error("IPv4 address/default route commands should be critical")
	}
	if plan.Setup[1].Critical || plan.Setup[8].Critical {
		t.Error("IPv6 commands should be non-critical for a dual-stack profile")
	}
}

func TestBuildPlanPureIPv6(t *testing.T) {
	p, err := profile.Parse([]byte(`{
	  "privateKey": "` + testPrivateKey + `",
	  "addresses": ["fdcc:ad94:bacf:61a4::cafe:5/128"],
	  "peers": [{"publicKey": "` + testPublicKey + `", "allowedIps": ["::/0"]}]
	}`))
	if err != nil {
		t.Fatalf("profile: %v", err)
	}
	plan := BuildPlan(Request{Iface: "Homing", Profile: p})
	joined := strings.Join(argsOf(plan.Setup), "\n")
	if !strings.Contains(joined, "interface ipv6 add address") || !strings.Contains(joined, "interface ipv6 add route prefix=::/0") {
		t.Fatalf("pure ipv6 plan wrong:\n%s", joined)
	}
	// 纯 IPv6 配置：IPv6 地址 / ::/0 路由失败必须是致命错误。
	for _, c := range plan.Setup {
		args := strings.Join(c.Args, " ")
		if strings.Contains(args, "ipv6 add address") || strings.Contains(args, "prefix=::/0") {
			if !c.Critical {
				t.Errorf("pure IPv6 command should be critical: %s", args)
			}
		}
	}
}

func TestBuildPlanCleanup(t *testing.T) {
	p := testProfile(t)
	plan := BuildPlan(Request{
		Iface:   "Homing",
		Profile: p,
		Endpoints: []EndpointRoute{
			{IP: net.ParseIP("203.0.113.10").To4(), Interface: "以太网", NextHop: net.ParseIP("192.168.1.1")},
		},
	})
	got := argsOf(plan.Cleanup)
	want := []string{
		"netsh interface ipv4 delete route prefix=203.0.113.10/32 interface=以太网 nexthop=192.168.1.1 store=active",
		"netsh interface ipv6 delete route prefix=::/0 interface=Homing store=active",
		"netsh interface ipv4 delete route prefix=0.0.0.0/0 interface=Homing store=active",
		"netsh interface ipv4 set dnsservers name=Homing source=dhcp",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("cleanup commands mismatch:\n got:\n  %s\nwant:\n  %s",
			strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

func TestBypassRouteIPv6(t *testing.T) {
	ep := EndpointRoute{
		IP:        net.ParseIP("2001:db8::10"),
		Interface: "WLAN",
		NextHop:   net.ParseIP("fe80::1"),
	}
	add, del := BypassRoute(ep)
	if got := strings.Join(add.Args, " "); got != "interface ipv6 add route prefix=2001:db8::10/128 interface=WLAN nexthop=fe80::1 metric=1 store=active" {
		t.Errorf("add = %q", got)
	}
	if got := strings.Join(del.Args, " "); got != "interface ipv6 delete route prefix=2001:db8::10/128 interface=WLAN nexthop=fe80::1 store=active" {
		t.Errorf("del = %q", got)
	}
}

func TestBypassRouteNoGateway(t *testing.T) {
	ep := EndpointRoute{IP: net.ParseIP("198.51.100.7"), Interface: "PPPoE"}
	add, _ := BypassRoute(ep)
	args := strings.Join(add.Args, " ")
	if !strings.Contains(args, "interface=PPPoE metric=1") || strings.Contains(args, "nexthop=") {
		t.Errorf("on-link bypass route wrong: %q", args)
	}
}

func TestDNSCmds(t *testing.T) {
	cmds := dnsCmds("Homing", []string{"192.168.1.1", "223.5.5.5", "2001:db8::53"})
	got := argsOf(cmds)
	want := []string{
		"netsh interface ipv4 set dnsservers name=Homing source=static address=192.168.1.1 register=primary validate=no",
		"netsh interface ipv4 add dnsservers name=Homing address=223.5.5.5 index=2 validate=no",
		"netsh interface ipv6 set dnsservers name=Homing source=static address=2001:db8::53 register=primary validate=no",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("dns commands mismatch:\n got:\n  %s\nwant:\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

func TestDNSIgnoresInvalid(t *testing.T) {
	cmds := dnsCmds("Homing", []string{"", "not-an-ip", "10.8.0.1:53"})
	if len(cmds) != 1 || !strings.Contains(strings.Join(cmds[0].Args, " "), "address=10.8.0.1") {
		t.Fatalf("dns commands = %v", argsOf(cmds))
	}
}

// fakeRunner 记录所有执行过的命令，可注入错误。
type fakeRunner struct {
	called []string
	failOn map[string]error
}

func (f *fakeRunner) Run(name string, args ...string) (string, error) {
	line := name + " " + strings.Join(args, " ")
	f.called = append(f.called, line)
	if err, ok := f.failOn[line]; ok {
		return "fake failure", err
	}
	return "", nil
}

var errFake = &RunError{Command: "fake", Err: errTest}

type testErr struct{}

func (*testErr) Error() string { return "test error" }

var errTest = &testErr{}

func TestExecPlan(t *testing.T) {
	p := testProfile(t)
	plan := BuildPlan(Request{Iface: "Homing", Profile: p})
	f := &fakeRunner{}
	critical, soft := ExecPlan(f, plan.Setup)
	if critical != nil || len(soft) != 0 {
		t.Fatalf("unexpected errors: critical=%v soft=%v", critical, soft)
	}
	if len(f.called) != len(plan.Setup) {
		t.Fatalf("called %d, want %d", len(f.called), len(plan.Setup))
	}

	// 非致命命令失败：只进 soft，不中断后续命令（IPv6 MTU 属于非致命）。
	f = &fakeRunner{failOn: map[string]error{
		plan.Setup[3].String(): errFake,
	}}
	critical, soft = ExecPlan(f, plan.Setup)
	if critical != nil {
		t.Fatalf("critical error not expected: %v", critical)
	}
	if len(soft) != 1 || len(f.called) != len(plan.Setup) {
		t.Fatalf("soft=%v called=%d", soft, len(f.called))
	}

	// 致命命令失败：立即停止。
	f = &fakeRunner{failOn: map[string]error{
		plan.Setup[0].String(): errFake,
	}}
	critical, _ = ExecPlan(f, plan.Setup)
	if critical == nil {
		t.Fatal("expected critical error")
	}
	if len(f.called) != 1 {
		t.Fatalf("should stop after first failure, called=%d", len(f.called))
	}
}

func TestFormatPlan(t *testing.T) {
	p := testProfile(t)
	plan := BuildPlan(Request{Iface: "Homing", Profile: p})
	out := FormatPlan(plan)
	if !strings.Contains(out, "[连接]") || !strings.Contains(out, "netsh interface ipv4 add address") {
		t.Errorf("format output = %q", out)
	}
	if !strings.Contains(out, "[断开清理]") {
		t.Errorf("format output missing cleanup: %q", out)
	}
}

func TestStaleCleanupCommands(t *testing.T) {
	p := testProfile(t)
	cmds := StaleCleanupCommands("Homing", p, []EndpointRoute{{IP: net.ParseIP("203.0.113.10").To4(), Interface: "以太网"}})
	if len(cmds) == 0 {
		t.Fatal("expected stale cleanup commands")
	}
	joined := strings.Join(argsOf(cmds), "\n")
	for _, want := range []string{"delete route prefix=0.0.0.0/0", "delete route prefix=203.0.113.10/32"} {
		if !strings.Contains(joined, want) {
			t.Errorf("stale cleanup missing %q in:\n%s", want, joined)
		}
	}
}
