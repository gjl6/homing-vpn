package main

// 隧道内探针回显管理器。
//
// 客户端每 12s 往隧道网关地址:probe-port 发一个小 UDP 包，core 原样回显；
// 连续 3 次收不到回包客户端就判定数据面已断。1.3.0 起回显不再是一次性 goroutine，
// 而是由管理器跟随 AddressV4 变化重绑、读错误退避重试、并统计 bound/包数/最后回包时间，
// 供 /readyz 与 /api/status 使用。

import (
	"errors"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"time"
)

const (
	// probeReadTimeout 是阻塞读的超时，用来定期检查隧道地址是否变化（不依赖有流量）。
	probeReadTimeout = 2 * time.Second
	// probeRetryDelay 是绑定失败/重建后的退避时间，避免地址抖动或端口被占时紧循环。
	probeRetryDelay = time.Second
	// probeReadErrSleep 是单次读错误后的短暂退避。
	probeReadErrSleep = 100 * time.Millisecond
	// probeMaxReadErrs 是连续读错误达到多少次后关闭重建。
	probeMaxReadErrs = 20
)

// probeSnapshot 是探针状态的只读快照。
type probeSnapshot struct {
	Bound     bool
	Addr      string
	Packets   int64
	LastReply time.Time
	LastErr   string
	Rebuilds  int64
}

type probeManager struct {
	mu        sync.Mutex
	bound     bool
	addr      string
	packets   int64
	lastReply time.Time
	lastErr   string
	rebuilds  int64
}

var probeEcho = &probeManager{}

func (p *probeManager) snapshot() probeSnapshot {
	p.mu.Lock()
	defer p.mu.Unlock()
	return probeSnapshot{
		Bound:     p.bound,
		Addr:      p.addr,
		Packets:   p.packets,
		LastReply: p.lastReply,
		LastErr:   p.lastErr,
		Rebuilds:  p.rebuilds,
	}
}

func (p *probeManager) setBound(addr string) {
	p.mu.Lock()
	p.bound = true
	p.addr = addr
	p.lastErr = ""
	p.mu.Unlock()
}

func (p *probeManager) setUnbound(addr, lastErr string) {
	p.mu.Lock()
	p.bound = false
	p.addr = addr
	if lastErr != "" {
		p.lastErr = lastErr
	}
	p.mu.Unlock()
}

func (p *probeManager) setErr(msg string) {
	p.mu.Lock()
	p.lastErr = msg
	p.mu.Unlock()
}

func (p *probeManager) recordReply() {
	p.mu.Lock()
	p.packets++
	p.lastReply = time.Now()
	p.lastErr = ""
	p.mu.Unlock()
}

func (p *probeManager) noteRebuild(reason string) {
	p.mu.Lock()
	p.rebuilds++
	p.mu.Unlock()
	logChange("probe-rebuild", "隧道探针重建：%s（累计 %d 次）", reason, p.snapshot().Rebuilds)
}

// probeTarget 返回当前期望的探针绑定地址：AddressV4 的 IP + probePort。
// 返回 false 表示探针关闭或隧道地址尚未就绪。
func probeTarget() (*net.UDPAddr, bool) {
	if *probePort <= 0 {
		return nil, false
	}
	addr := currentAddressV4()
	if i := strings.IndexByte(addr, '/'); i > 0 {
		addr = addr[:i]
	}
	if strings.TrimSpace(addr) == "" {
		return nil, false
	}
	ip := net.ParseIP(strings.TrimSpace(addr))
	if ip == nil {
		return nil, false
	}
	return &net.UDPAddr{IP: ip, Port: *probePort}, true
}

// startProbeEcho 启动探针回显管理器（-probe-port=0 时关闭）。
func startProbeEcho() {
	if *probePort <= 0 {
		log.Printf("隧道探针已关闭（-probe-port=0）")
		return
	}
	go probeEcho.loop()
}

// loop 是探针管理器的单一协程：负责绑定、回显、地址跟随与失败重建。
func (p *probeManager) loop() {
	buf := make([]byte, 512)
	for {
		target, ok := probeTarget()
		if !ok {
			p.setUnbound("", "等待隧道地址（AddressV4 尚未就绪）")
			time.Sleep(probeRetryDelay)
			continue
		}
		conn, err := net.ListenUDP("udp", target)
		if err != nil {
			// 端口被占/地址撤销时 1s 后重试，不紧循环。
			p.setUnbound(target.String(), fmt.Sprintf("监听 %s 失败: %v", target, err))
			logChange("probe-bind", "隧道探针监听 %s 失败: %v（1s 后重试）", target, err)
			time.Sleep(probeRetryDelay)
			continue
		}
		p.setBound(conn.LocalAddr().String())
		logChangeReset("probe-bind")
		logChange("probe", "隧道探针回显已监听 %s", conn.LocalAddr().String())

		rebuildReason := ""
		readErrs := 0
		for rebuildReason == "" {
			_ = conn.SetReadDeadline(time.Now().Add(probeReadTimeout))
			n, from, rerr := conn.ReadFromUDP(buf)
			if rerr != nil {
				if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
					// 读超时：检查隧道地址是否变化，变化则关闭重绑。
					if cur, ok := probeTarget(); !ok || cur.String() != target.String() {
						rebuildReason = "隧道地址变化"
					}
					continue
				}
				if errors.Is(rerr, net.ErrClosed) {
					rebuildReason = "socket 已关闭"
					continue
				}
				readErrs++
				p.setErr(fmt.Sprintf("读取失败（连续 %d 次）: %v", readErrs, rerr))
				time.Sleep(probeReadErrSleep)
				if readErrs >= probeMaxReadErrs {
					rebuildReason = fmt.Sprintf("连续读错误 %d 次", readErrs)
				}
				continue
			}
			readErrs = 0
			if n == 0 {
				continue
			}
			if _, werr := conn.WriteToUDP(buf[:n], from); werr != nil {
				p.setErr(fmt.Sprintf("回显写失败: %v", werr))
				continue
			}
			p.recordReply()
		}
		_ = conn.Close()
		p.setUnbound("", "")
		p.noteRebuild(rebuildReason)
		time.Sleep(probeRetryDelay) // 重建退避：1s 后按最新地址重新绑定
	}
}

// probeCheck 供 /readyz 使用：探针关闭时不算 critical；开启时要求已绑定。
func probeCheck() (bool, string) {
	if *probePort <= 0 {
		return true, ""
	}
	snap := probeEcho.snapshot()
	if snap.Bound {
		return true, ""
	}
	detail := snap.LastErr
	if detail == "" {
		detail = "探针未绑定（等待隧道地址）"
	}
	return false, detail
}
