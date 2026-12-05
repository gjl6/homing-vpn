//go:build windows

// Package app 是 Windows 客户端的应用层：
//
//	本地存储（profiles/settings/logs）→ daemon 状态机 → 隧道实现；
//	另外负责单实例、UAC 提权、开机自启（schtasks）、退出/关机清理。
//
// UI 只依赖本包的 Controller，不直接碰 daemon / tunnel。
package app

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"homing/client-win/internal/daemon"
	"homing/client-win/internal/discovery"
	"homing/client-win/internal/netcfg"
	"homing/client-win/internal/netmon"
	"homing/client-win/internal/profile"
	"homing/client-win/internal/selfproxy"
	"homing/client-win/internal/store"
	"homing/client-win/internal/tunnel"
)

const (
	// AppName 是产品名（托盘、窗口标题）。
	AppName = "归途 Homing"
	// Version 客户端版本。
	Version = tunnel.Version
	// MainWindowTitle 主窗口标题（单实例/托盘用）。
	MainWindowTitle = AppName + " " + Version
	// MutexName 单实例互斥体名（Global 前缀保证跨会话唯一）。
	MutexName = `Global\HomingWinClient-1.0.3`
	// AutoStartTaskName 计划任务名。
	AutoStartTaskName = "HomingWinClient"
)

// Controller 应用层控制器。
type Controller struct {
	store  *store.Store
	runner *daemon.Runner

	mu       sync.Mutex
	profiles *store.ProfilesFile
	settings *store.Settings

	logMu sync.Mutex
	logs  []string

	selfMu      sync.Mutex
	selfClient  *selfproxy.Client
	selfStatus  selfproxy.Status
	selfErr     string
	selfChecked time.Time
}

// New 创建控制器（不启动 daemon 主循环）。
func New() (*Controller, error) {
	dir := strings.TrimSpace(os.Getenv("HOMING_DATA_DIR"))
	if dir == "" {
		dir = store.DefaultDir()
	}
	s, err := store.New(dir)
	if err != nil {
		return nil, err
	}
	c := &Controller{store: s}
	pf, err := s.LoadProfiles()
	if err != nil {
		// 配置损坏时不要直接崩溃：备份坏文件，从空列表开始。
		bad := filepath.Join(s.Dir(), "profiles.json.corrupt-"+time.Now().Format("20060102-150405"))
		_ = os.Rename(filepath.Join(s.Dir(), "profiles.json"), bad)
		c.logf("profiles.json 损坏（已备份到 %s），以空配置列表启动: %v", bad, err)
		pf = &store.ProfilesFile{Version: store.FilesVersion}
	}
	c.profiles = pf
	st, err := s.LoadSettings()
	if err != nil {
		c.logf("settings.json 损坏，使用默认设置: %v", err)
		st = &store.Settings{}
	}
	c.settings = st
	c.selfClient = selfproxy.New("")
	c.runner = daemon.New(daemon.Deps{
		Up:           c.upTunnel,
		Discover:     c.discover,
		HasIPv6:      discovery.HasGlobalIPv6,
		NetSignature: c.netSignature,
		NetSummary:   c.netSummary,
		Logf:         func(line string) { c.logf("%s", line) },
	})
	return c, nil
}

// Start 启动 daemon 主循环，并清理上次异常退出残留的网络配置。
func (c *Controller) Start() {
	c.logf("%s %s 启动（数据目录 %s）", AppName, Version, c.store.Dir())
	for _, line := range tunnel.CleanupStale(c.store.Dir(), netcfg.ExecRunner{}) {
		c.logf("%s", line)
	}
	go c.runner.Run()
}

// Shutdown 停止 daemon 并保存设置（幂等）。
func (c *Controller) Shutdown() {
	c.runner.Stop()
	c.mu.Lock()
	if c.settings != nil {
		_ = c.store.SaveSettings(c.settings)
	}
	c.mu.Unlock()
	c.logf("客户端退出")
}

// Store 返回本地存储（UI 导出日志等用）。
func (c *Controller) Store() *store.Store { return c.store }

// ------------------------------- 日志 -------------------------------

func (c *Controller) logf(format string, args ...interface{}) {
	msg := fmt.Sprintf(format, args...)
	line := time.Now().Format("2006-01-02 15:04:05") + " " + msg
	c.logMu.Lock()
	c.logs = append(c.logs, line)
	if len(c.logs) > 2000 {
		c.logs = c.logs[len(c.logs)-2000:]
	}
	c.logMu.Unlock()
	_ = c.store.AppendLog(msg)
}

// Logf 写一条应用日志（GUI 里也可用于记录诊断信息）。
func (c *Controller) Logf(format string, args ...interface{}) { c.logf(format, args...) }

// LogLines 返回应用层日志（最近 n 行，n<=0 表示全部）。
func (c *Controller) LogLines(n int) []string {
	c.logMu.Lock()
	defer c.logMu.Unlock()
	lines := c.logs
	if n > 0 && len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return append([]string{}, lines...)
}

// ExportLog 导出全部日志到 dst。
func (c *Controller) ExportLog(dst string) error {
	if err := c.store.ExportLog(dst); err != nil {
		return err
	}
	c.logf("日志已导出到 %s", dst)
	return nil
}

// ------------------------------- 配置管理 -------------------------------

// Profiles 返回全部本地配置（副本）。
func (c *Controller) Profiles() []store.StoredProfile {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]store.StoredProfile{}, c.profiles.Profiles...)
}

// ActiveProfileID 返回上次选中/连接的配置 ID。
func (c *Controller) ActiveProfileID() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.profiles.ActiveID
}

// SetActive 设置当前配置（仅保存选择，不断开连接）。
func (c *Controller) SetActive(id string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.profiles.ActiveID = id
	return c.store.SaveProfiles(c.profiles)
}

// ImportRaw 导入一份配置原文（JSON / .conf），校验后保存。
// name 非空时覆盖显示名。已存在相同原文时只更新名字。
func (c *Controller) ImportRaw(raw, name string) (store.StoredProfile, error) {
	p, err := profile.Parse([]byte(raw))
	if err != nil {
		return store.StoredProfile{}, err
	}
	display := strings.TrimSpace(name)
	if display == "" {
		display = p.Name
	}
	if display == "" {
		display = "导入的配置"
	}
	format := "conf"
	if profile.IsJSON(raw) {
		format = "json"
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := range c.profiles.Profiles {
		if c.profiles.Profiles[i].Raw == raw {
			c.profiles.Profiles[i].Name = display
			if err := c.store.SaveProfiles(c.profiles); err != nil {
				return store.StoredProfile{}, err
			}
			return c.profiles.Profiles[i], nil
		}
	}
	prof := store.StoredProfile{
		ID:         store.NewID(),
		Name:       display,
		Raw:        raw,
		Format:     format,
		ImportedAt: time.Now().Unix(),
	}
	c.profiles.Profiles = append(c.profiles.Profiles, prof)
	if c.profiles.ActiveID == "" {
		c.profiles.ActiveID = prof.ID
	}
	if err := c.store.SaveProfiles(c.profiles); err != nil {
		return store.StoredProfile{}, err
	}
	c.logf("已导入配置「%s」（%s，端点 %s）", display, format, firstEndpoint(p))
	return prof, nil
}

// UpdateRaw 修改指定配置的原文（校验后保存；下次连接 / 强制重建时生效）。
func (c *Controller) UpdateRaw(id, raw string) error {
	p, err := profile.Parse([]byte(raw))
	if err != nil {
		return err
	}
	format := "conf"
	if profile.IsJSON(raw) {
		format = "json"
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := range c.profiles.Profiles {
		if c.profiles.Profiles[i].ID != id {
			continue
		}
		c.profiles.Profiles[i].Raw = raw
		c.profiles.Profiles[i].Format = format
		if strings.TrimSpace(c.profiles.Profiles[i].Name) == "" {
			c.profiles.Profiles[i].Name = p.Name
		}
		if err := c.store.SaveProfiles(c.profiles); err != nil {
			return err
		}
		c.logf("已更新配置「%s」（%s）", c.profiles.Profiles[i].Name, format)
		return nil
	}
	return fmt.Errorf("配置不存在")
}

// DeleteProfile 删除配置。
func (c *Controller) DeleteProfile(id string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := c.profiles.Profiles[:0]
	found := false
	for _, p := range c.profiles.Profiles {
		if p.ID == id {
			found = true
			continue
		}
		out = append(out, p)
	}
	if !found {
		return fmt.Errorf("配置不存在")
	}
	c.profiles.Profiles = out
	if c.profiles.ActiveID == id {
		c.profiles.ActiveID = ""
		if len(c.profiles.Profiles) > 0 {
			c.profiles.ActiveID = c.profiles.Profiles[0].ID
		}
	}
	return c.store.SaveProfiles(c.profiles)
}

// RenameProfile 重命名配置（只改显示名）。
func (c *Controller) RenameProfile(id, name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return fmt.Errorf("名称不能为空")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := range c.profiles.Profiles {
		if c.profiles.Profiles[i].ID == id {
			c.profiles.Profiles[i].Name = name
			return c.store.SaveProfiles(c.profiles)
		}
	}
	return fmt.Errorf("配置不存在")
}

// LoadProfile 解析指定配置。
func (c *Controller) LoadProfile(id string) (*profile.Profile, error) {
	c.mu.Lock()
	var raw, name string
	var ok bool
	for _, p := range c.profiles.Profiles {
		if p.ID == id {
			raw, name, ok = p.Raw, p.Name, true
			break
		}
	}
	c.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("配置不存在")
	}
	p, err := profile.Parse([]byte(raw))
	if err != nil {
		return nil, fmt.Errorf("配置「%s」无法解析: %w", name, err)
	}
	p.Name = name
	return p, nil
}

// ------------------------------- 连接控制 -------------------------------

// Connect 连接指定配置。
func (c *Controller) Connect(id string) error {
	p, err := c.LoadProfile(id)
	if err != nil {
		return err
	}
	_ = c.SetActive(id)
	c.mu.Lock()
	c.settings.LastProfileID = id
	_ = c.store.SaveSettings(c.settings)
	c.mu.Unlock()
	c.selfMu.Lock()
	c.selfClient = selfproxy.New(p.EffectiveSelfAPI())
	c.selfStatus = selfproxy.Status{}
	c.selfErr = ""
	c.selfChecked = time.Time{}
	c.selfMu.Unlock()
	c.runner.SetSelfProxyNote("")
	return c.runner.Connect(p)
}

// Disconnect 断开当前连接。
func (c *Controller) Disconnect() error {
	return c.runner.Disconnect()
}

// ForceRebuild 强制重建当前隧道。
func (c *Controller) ForceRebuild() error {
	return c.runner.ForceRebuild()
}

// Snapshot 返回状态快照。
func (c *Controller) Snapshot() daemon.Status {
	return c.runner.Snapshot()
}

// IsConnected 当前是否已连接。
func (c *Controller) IsConnected() bool { return c.runner.IsConnected() }

// IsConnecting 当前是否正在连接/重建。
func (c *Controller) IsConnecting() bool { return c.runner.IsConnecting() }

// upTunnel 建立隧道（daemon 回调）。
func (c *Controller) upTunnel(p *profile.Profile) (daemon.Tunnel, error) {
	return tunnel.Up(p, tunnel.Options{StateDir: c.store.Dir(), Logf: c.logf})
}

// ------------------------------- 公告板 / 代理 -------------------------------

// QueryDiscovery 手动查询一次公告板（不要求已连接）。
func (c *Controller) QueryDiscovery() (discovery.Result, error) {
	id := c.ActiveProfileID()
	if id == "" {
		return discovery.Result{}, fmt.Errorf("还没有选中配置")
	}
	p, err := c.LoadProfile(id)
	if err != nil {
		return discovery.Result{}, err
	}
	res := c.discover(p)
	if res.Error != "" {
		return res, fmt.Errorf("%s", res.Error)
	}
	return res, nil
}

// discover 查询公告板（daemon / 手动共用）。
func (c *Controller) discover(p *profile.Profile) discovery.Result {
	ifIndex, localIP, physicalDNS := discovery.PhysicalConfig()
	opts := discovery.Options{
		IfIndex:    ifIndex,
		LocalAddr:  localIP,
		DNSServers: discovery.DNSServers(p, physicalDNS),
		Bypass:     c.tempBypass,
	}
	return discovery.Fetch(p, opts)
}

// tempBypass 给公告板 DNS 服务器临时加物理旁路路由。
func (c *Controller) tempBypass(ip net.IP) (func(), error) {
	return tunnel.AddTempBypass(ip, netcfg.ExecRunner{})
}

// RefreshSelfProxy 查询隧道内代理自助接口（经隧道，需要已连接）。
func (c *Controller) RefreshSelfProxy(ctx context.Context) (selfproxy.Status, error) {
	c.selfMu.Lock()
	client := c.selfClient
	c.selfMu.Unlock()
	if client == nil {
		client = selfproxy.New("")
	}
	st, err := client.Fetch(ctx)
	c.selfMu.Lock()
	if err == nil {
		c.selfStatus = st
		c.selfErr = ""
		c.selfChecked = time.Now()
	} else {
		c.selfErr = err.Error()
	}
	c.selfMu.Unlock()
	if err != nil {
		c.runner.SetSelfProxyNote("代理出口查询失败: " + truncate(err.Error(), 60))
		c.logf("代理出口状态查询失败: %v", err)
		return st, err
	}
	c.runner.SetSelfProxyNote("代理出口: " + st.Describe())
	c.logf("代理出口状态: %s（allowed=%v enabled=%v）", st.Describe(), st.Allowed, st.Enabled)
	return st, nil
}

// ToggleSelfProxy 切换代理出口开关。
func (c *Controller) ToggleSelfProxy(ctx context.Context) (selfproxy.Status, error) {
	c.selfMu.Lock()
	client := c.selfClient
	c.selfMu.Unlock()
	if client == nil {
		return selfproxy.Status{}, fmt.Errorf("尚未连接")
	}
	st, err := client.Fetch(ctx)
	if err != nil {
		return st, err
	}
	if !st.Allowed {
		return st, fmt.Errorf("%s", st.Describe())
	}
	next, err := client.SetEnabled(ctx, !st.Enabled)
	if err != nil {
		return next, err
	}
	c.runner.SetSelfProxyNote("代理出口: " + next.Describe())
	c.logf("代理出口已%s（服务端反馈: %s）", map[bool]string{true: "开启", false: "关闭"}[next.Enabled], next.Message)
	return next, nil
}

// SelfProxyNote 返回最近的代理出口状态文字。
func (c *Controller) SelfProxyNote() string {
	c.selfMu.Lock()
	defer c.selfMu.Unlock()
	if c.selfErr != "" {
		return "代理出口: " + truncate(c.selfErr, 80)
	}
	return c.selfStatus.Describe()
}

// ------------------------------- 开机自启 / 设置 -------------------------------

// AutoStartEnabled 查询是否已设置开机自启（计划任务存在）。
func (c *Controller) AutoStartEnabled() bool {
	return autoStartTaskExists()
}

// SetAutoStart 打开/关闭开机自启；同时持久化到 settings.json。
func (c *Controller) SetAutoStart(enabled bool) error {
	if err := setAutoStartTask(enabled); err != nil {
		return err
	}
	c.mu.Lock()
	c.settings.AutoStart = enabled
	err := c.store.SaveSettings(c.settings)
	c.mu.Unlock()
	if err != nil {
		return err
	}
	if enabled {
		c.logf("已开启开机自启（计划任务 %s，登录后以管理员权限启动）", AutoStartTaskName)
	} else {
		c.logf("已关闭开机自启")
	}
	return nil
}

// LastProfileID 返回上次连接 / 选中的配置 ID。
func (c *Controller) LastProfileID() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.profiles.ActiveID != "" {
		return c.profiles.ActiveID
	}
	return c.settings.LastProfileID
}

// ------------------------------- 网络签名（daemon 回调） -------------------------------

func (c *Controller) netSignature() (sig string, hasDefault bool, ok bool) {
	s, err := netmon.Collect()
	if err != nil {
		return "", false, false
	}
	return s.Fingerprint(), s.HasDefault, true
}

func (c *Controller) netSummary() string {
	s, err := netmon.Collect()
	if err != nil {
		return "网络采集失败: " + err.Error()
	}
	return s.Summary()
}

// ------------------------------- 工具 -------------------------------

func firstEndpoint(p *profile.Profile) string {
	if p == nil || len(p.Peers) == 0 {
		return "-"
	}
	if p.Peers[0].Endpoint != "" {
		return p.Peers[0].Endpoint
	}
	if len(p.Endpoints) > 0 {
		return p.Endpoints[0]
	}
	return "-"
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}
