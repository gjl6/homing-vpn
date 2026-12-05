//go:build windows

package tunnel

import (
	"fmt"
	"net"

	"homing/client-win/internal/netcfg"
	"homing/client-win/internal/netmon"
)

// AddTempBypass 为某个目的 IP（通常是公告板 DNS 服务器）临时添加一条物理旁路路由，
// 让隧道已建立时的 DNS 查询也能确定地走物理网卡。返回的 cleanup 用于删除该路由。
//
// 用于 discovery.Options.Bypass：即使系统路由表里默认路由指向 Wintun，
// 最长前缀匹配的 /32 物理路由也一定优先，不依赖 IP_UNICAST_IF 的 Windows 版本差异。
func AddTempBypass(ip net.IP, runner netcfg.Runner) (func(), error) {
	if ip == nil {
		return nil, fmt.Errorf("目的 IP 为空")
	}
	if runner == nil {
		runner = netcfg.ExecRunner{}
	}
	route, err := netmon.RouteFor(ip)
	if err != nil {
		return nil, err
	}
	ep := netcfg.EndpointRoute{IP: ip, Interface: route.Interface, NextHop: route.NextHop}
	add, del := netcfg.BypassRoute(ep)
	if _, err := runner.Run(add.Name, add.Args...); err != nil {
		return nil, err
	}
	return func() {
		_, _ = runner.Run(del.Name, del.Args...)
	}, nil
}
