//go:build windows

package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"homing/client-win/internal/netcfg"
	"homing/client-win/internal/profile"
	"homing/client-win/internal/store"
	"homing/client-win/internal/tunnel"
)

// runDryRun 打印连接某配置将执行的 netsh 命令（不创建适配器、不需要管理员）。
func runDryRun(arg, dataDir string) int {
	p, source, err := loadProfileArg(arg, dataDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "加载配置失败：%v\n", err)
		return 1
	}
	info, plan, err := tunnel.BuildDryRunPlan(p)
	if err != nil {
		fmt.Fprintf(os.Stderr, "生成连接计划失败：%v\n", err)
		return 1
	}
	fmt.Printf("== 归途 Homing dry-run-connect ==\n")
	fmt.Printf("版本：%s\n", tunnel.VersionString())
	fmt.Printf("配置来源：%s\n", source)
	fmt.Printf("配置摘要：%s\n", p.Summary())
	fmt.Printf("MTU：%d；隧道地址：%s\n", p.MTU, strings.Join(p.Addresses, ", "))
	fmt.Printf("DNS：%v\n", p.DNS)
	fmt.Printf("探针：%s:%d（活跃 %ds / 空闲 %ds / 超时 %dms）\n",
		p.Probe.Host, p.Probe.Port, p.Probe.Interval, p.Probe.IdleInterval, p.Probe.TimeoutMs)
	if p.Discovery.Enabled {
		fmt.Printf("公告板：%s（preferred=%s，autoFollow=%v）\n", p.Discovery.Record, p.Discovery.Preferred, p.Discovery.AutoFollow)
	} else {
		fmt.Printf("公告板：未启用\n")
	}
	fmt.Printf("wintun.dll：")
	if info.WintunVersion != "" {
		fmt.Printf("OK %s（%s）\n", info.WintunVersion, info.WintunPath)
	} else {
		fmt.Printf("不可用（%s）\n", info.WintunPath)
	}
	fmt.Printf("解析后的端点：%v\n", info.Endpoints)
	if info.Network.Adapters != nil || info.Network.BestV4Index != 0 {
		fmt.Printf("物理网络：%s\n", info.Network.Summary())
	}
	for _, r := range info.Routes {
		fmt.Printf("端点旁路：%s → 物理网卡 %q，网关 %v\n", r.IP, r.Interface, r.NextHop)
	}
	for _, w := range info.Warnings {
		fmt.Printf("提示：%s\n", w)
	}
	fmt.Printf("\n%s", netcfg.FormatPlan(plan))
	fmt.Printf("\n（dry-run 模式：没有创建 Wintun 适配器，也没有执行任何命令）\n")
	return 0
}

// loadProfileArg 加载配置：优先当作文件路径，其次当作本地已保存配置（ID / 名称 / 序号）。
func loadProfileArg(arg, dataDir string) (*profile.Profile, string, error) {
	arg = strings.TrimSpace(arg)
	if arg == "" {
		return nil, "", fmt.Errorf("参数为空")
	}
	if st, err := os.Stat(arg); err == nil && !st.IsDir() {
		data, err := os.ReadFile(arg)
		if err != nil {
			return nil, "", err
		}
		p, err := profile.Parse(data)
		if err != nil {
			return nil, "", fmt.Errorf("%s: %w", arg, err)
		}
		return p, "文件 " + arg, nil
	}
	dir := dataDir
	if dir == "" {
		if env := strings.TrimSpace(os.Getenv("HOMING_DATA_DIR")); env != "" {
			dir = env
		} else {
			dir = store.DefaultDir()
		}
	}
	s, err := store.New(dir)
	if err != nil {
		return nil, "", fmt.Errorf("打开数据目录 %s 失败（也可以直接传配置文件路径）: %w", dir, err)
	}
	pf, err := s.LoadProfiles()
	if err != nil {
		return nil, "", err
	}
	// 1) 精确 ID
	for _, sp := range pf.Profiles {
		if sp.ID == arg {
			p, err := profile.Parse([]byte(sp.Raw))
			if err != nil {
				return nil, "", err
			}
			p.Name = sp.Name
			return p, fmt.Sprintf("本地配置「%s」(%s)", sp.Name, sp.ID), nil
		}
	}
	// 2) 精确名称
	for _, sp := range pf.Profiles {
		if sp.Name == arg {
			p, err := profile.Parse([]byte(sp.Raw))
			if err != nil {
				return nil, "", err
			}
			p.Name = sp.Name
			return p, fmt.Sprintf("本地配置「%s」(%s)", sp.Name, sp.ID), nil
		}
	}
	// 3) 1 起始的序号
	if n, err := strconv.Atoi(arg); err == nil && n >= 1 && n <= len(pf.Profiles) {
		sp := pf.Profiles[n-1]
		p, err := profile.Parse([]byte(sp.Raw))
		if err != nil {
			return nil, "", err
		}
		p.Name = sp.Name
		return p, fmt.Sprintf("本地配置 #%d「%s」(%s)", n, sp.Name, sp.ID), nil
	}
	// 4) 名称前缀
	for _, sp := range pf.Profiles {
		if strings.HasPrefix(sp.Name, arg) {
			p, err := profile.Parse([]byte(sp.Raw))
			if err != nil {
				return nil, "", err
			}
			p.Name = sp.Name
			return p, fmt.Sprintf("本地配置「%s」(%s)", sp.Name, sp.ID), nil
		}
	}
	names := make([]string, 0, len(pf.Profiles))
	for i, sp := range pf.Profiles {
		names = append(names, fmt.Sprintf("%d.%s", i+1, sp.Name))
	}
	return nil, "", fmt.Errorf("找不到配置 %q（已保存：%s；也可以直接传配置文件路径）", arg, strings.Join(names, "，"))
}
