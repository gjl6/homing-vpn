//go:build windows

package tunnel

import (
	"fmt"
	"net"
	"strings"

	"homing/client-win/internal/netcfg"
	"homing/client-win/internal/netmon"
	"homing/client-win/internal/profile"
)

// DryRunInfo 是 --dry-run-connect 的采集结果。
type DryRunInfo struct {
	Profile       *profile.Profile       `json:"profile,omitempty"`
	Endpoints     []string               `json:"endpoints,omitempty"`
	Routes        []netcfg.EndpointRoute `json:"routes,omitempty"`
	Network       netmon.Snapshot        `json:"networkSnapshot"`
	Warnings      []string               `json:"warnings,omitempty"`
	WintunVersion string                 `json:"wintunVersion,omitempty"`
	WintunPath    string                 `json:"wintunPath,omitempty"`
}

// BuildDryRunPlan 在不创建适配器、不执行任何命令的前提下，生成连接将执行的 netsh 计划。
// 用于 --dry-run-connect 与用户排查网络环境。
func BuildDryRunPlan(p *profile.Profile) (*DryRunInfo, netcfg.Plan, error) {
	if p == nil {
		return nil, netcfg.Plan{}, fmt.Errorf("配置为空")
	}
	if err := p.Normalize(); err != nil {
		return nil, netcfg.Plan{}, err
	}
	info := &DryRunInfo{Profile: p}
	if snap, err := netmon.Collect(); err == nil {
		info.Network = snap
		info.Warnings = append(info.Warnings, "网络: "+snap.Summary())
		if !snap.HasDefault {
			info.Warnings = append(info.Warnings, "当前网络没有默认路由（未联网？），实际连接会失败")
		}
		if !snap.HasGlobalIPv6() {
			info.Warnings = append(info.Warnings, "本机没有公网 IPv6：IPv6 端点会被跳过 / 无法连接")
		}
	} else {
		info.Warnings = append(info.Warnings, "采集网络状态失败: "+err.Error())
	}
	if v, path, err := CheckWintun(); err == nil {
		info.WintunVersion, info.WintunPath = v, path
	} else {
		info.WintunPath = path
		info.Warnings = append(info.Warnings, "wintun: "+err.Error())
	}
	resolved, warns, err := ResolveEndpoints(p, info.Network.HasDefault)
	info.Warnings = append(info.Warnings, warns...)
	if err != nil {
		return info, netcfg.Plan{}, err
	}
	info.Endpoints = resolved
	var routes []netcfg.EndpointRoute
	for _, ep := range resolved {
		host, _, err := net.SplitHostPort(ep)
		if err != nil {
			continue
		}
		ip := net.ParseIP(strings.Trim(host, "[]"))
		if ip == nil {
			continue
		}
		route, err := netmon.RouteFor(ip)
		if err != nil {
			info.Warnings = append(info.Warnings, fmt.Sprintf("端点 %s 找不到物理出口: %v", ip, err))
			continue
		}
		r := netcfg.EndpointRoute{IP: ip, Interface: route.Interface, NextHop: route.NextHop}
		routes = append(routes, r)
		info.Warnings = append(info.Warnings, fmt.Sprintf("端点 %s 走物理网卡 %q（网关 %v）", ip, route.Interface, route.NextHop))
	}
	info.Routes = routes
	plan := netcfg.BuildPlan(netcfg.Request{Iface: IfaceName, Profile: p, Endpoints: routes})
	return info, plan, nil
}
