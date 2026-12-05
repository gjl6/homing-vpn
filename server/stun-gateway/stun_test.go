package main

// STUN 报文解析单测：覆盖 IPv4/IPv6 的 XOR-MAPPED-ADDRESS 与 MAPPED-ADDRESS。

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
)

func testTxID() []byte {
	return []byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x10, 0x20, 0x30, 0x40}
}

// stunAttr 编码一个 STUN 属性（值按 4 字节对齐补 padding）。
func stunAttr(attrType uint16, val []byte) []byte {
	attr := make([]byte, 4+len(val))
	binary.BigEndian.PutUint16(attr[0:2], attrType)
	binary.BigEndian.PutUint16(attr[2:4], uint16(len(val)))
	copy(attr[4:], val)
	if pad := len(val) % 4; pad != 0 {
		attr = append(attr, make([]byte, 4-pad)...)
	}
	return attr
}

// mappedAttrVal 编码 MAPPED-ADDRESS / XOR-MAPPED-ADDRESS 属性的值。
func mappedAttrVal(family byte, ip net.IP, port int, xor bool, txID []byte) []byte {
	raw := ip.To4()
	valLen := 8
	if family == 0x02 {
		raw = ip.To16()
		valLen = 20
	}
	if raw == nil {
		panic("测试地址格式错误")
	}
	val := make([]byte, valLen)
	val[1] = family
	binary.BigEndian.PutUint16(val[2:4], uint16(port))
	copy(val[4:], raw)
	if xor {
		binary.BigEndian.PutUint16(val[2:4], uint16(port)^uint16(stunMagicCookie>>16))
		key := make([]byte, 16)
		binary.BigEndian.PutUint32(key[0:4], stunMagicCookie)
		copy(key[4:16], txID)
		for i := range raw {
			val[4+i] ^= key[i]
		}
	}
	return val
}

func stunResponse(txID []byte, attrs ...[]byte) []byte {
	var body []byte
	for _, a := range attrs {
		body = append(body, a...)
	}
	msg := make([]byte, 20)
	binary.BigEndian.PutUint16(msg[0:2], stunBindingResp)
	binary.BigEndian.PutUint16(msg[2:4], uint16(len(body)))
	binary.BigEndian.PutUint32(msg[4:8], stunMagicCookie)
	copy(msg[8:20], txID)
	return append(msg, body...)
}

func TestParseMappedIPv4XOR(t *testing.T) {
	txID := testTxID()
	ip := net.ParseIP("203.0.113.7")
	pkt := stunResponse(txID, stunAttr(attrXorMapped, mappedAttrVal(0x01, ip, 40007, true, txID)))
	gotIP, gotPort, ok := parseMapped(pkt)
	if !ok {
		t.Fatal("解析 IPv4 XOR-MAPPED-ADDRESS 失败")
	}
	if !gotIP.Equal(ip) {
		t.Fatalf("IP 期望 %s，实际 %s", ip, gotIP)
	}
	if gotPort != 40007 {
		t.Fatalf("端口期望 40007，实际 %d", gotPort)
	}
}

func TestParseMappedIPv4Plain(t *testing.T) {
	txID := testTxID()
	ip := net.ParseIP("198.51.100.23")
	pkt := stunResponse(txID, stunAttr(attrMappedAddr, mappedAttrVal(0x01, ip, 3478, false, txID)))
	gotIP, gotPort, ok := parseMapped(pkt)
	if !ok {
		t.Fatal("解析 IPv4 MAPPED-ADDRESS 失败")
	}
	if !gotIP.Equal(ip) || gotPort != 3478 {
		t.Fatalf("期望 %s:3478，实际 %s:%d", ip, gotIP, gotPort)
	}
}

func TestParseMappedIPv6XOR(t *testing.T) {
	txID := testTxID()
	ip := net.ParseIP("2001:db8::1234")
	pkt := stunResponse(txID, stunAttr(attrXorMapped, mappedAttrVal(0x02, ip, 5000, true, txID)))
	gotIP, gotPort, ok := parseMapped(pkt)
	if !ok {
		t.Fatal("解析 IPv6 XOR-MAPPED-ADDRESS 失败")
	}
	if !gotIP.Equal(ip) {
		t.Fatalf("IPv6 期望 %s，实际 %s", ip, gotIP)
	}
	if gotPort != 5000 {
		t.Fatalf("端口期望 5000，实际 %d", gotPort)
	}
}

func TestParseMappedIPv6Plain(t *testing.T) {
	txID := testTxID()
	ip := net.ParseIP("2400:3200::1")
	pkt := stunResponse(txID, stunAttr(attrMappedAddr, mappedAttrVal(0x02, ip, 6000, false, txID)))
	gotIP, gotPort, ok := parseMapped(pkt)
	if !ok {
		t.Fatal("解析 IPv6 MAPPED-ADDRESS 失败")
	}
	if !gotIP.Equal(ip) || gotPort != 6000 {
		t.Fatalf("期望 %s:6000，实际 %s:%d", ip, gotIP, gotPort)
	}
}

// 前面有非地址属性（带 padding）时也要能正确跳到 MAPPED-ADDRESS。
func TestParseMappedSkipsOtherAttrs(t *testing.T) {
	txID := testTxID()
	software := stunAttr(0x8022, []byte("test")) // 4 字节，不带 padding
	unknown := stunAttr(0x8023, []byte("hello")) // 5 字节，带 3 字节 padding
	ip := net.ParseIP("8.8.4.4")
	mapped := stunAttr(attrXorMapped, mappedAttrVal(0x01, ip, 12345, true, txID))
	pkt := stunResponse(txID, software, unknown, mapped)
	gotIP, gotPort, ok := parseMapped(pkt)
	if !ok {
		t.Fatal("跳过其它属性后解析失败")
	}
	if !gotIP.Equal(ip) || gotPort != 12345 {
		t.Fatalf("期望 %s:12345，实际 %s:%d", ip, gotIP, gotPort)
	}
}

func TestParseMappedRejectsInvalidPackets(t *testing.T) {
	txID := testTxID()
	v4 := mappedAttrVal(0x01, net.ParseIP("1.2.3.4"), 1000, true, txID)

	// 非 Binding 成功响应
	wrongType := stunResponse(txID, stunAttr(attrXorMapped, v4))
	binary.BigEndian.PutUint16(wrongType[0:2], stunBindingReq)
	if _, _, ok := parseMapped(wrongType); ok {
		t.Fatal("非 Binding 响应不应解析成功")
	}

	// 报文头不完整
	if _, _, ok := parseMapped([]byte{0x01, 0x01, 0, 0}); ok {
		t.Fatal("过短报文不应解析成功")
	}

	// 属性长度越界
	overrun := stunResponse(txID, stunAttr(attrXorMapped, v4))
	binary.BigEndian.PutUint16(overrun[22:24], 1000) // 把属性长度改大
	if _, _, ok := parseMapped(overrun); ok {
		t.Fatal("属性长度越界不应解析成功")
	}

	// 未知地址族
	familyVal := append([]byte(nil), v4...)
	familyVal[1] = 0x03
	if _, _, ok := parseMapped(stunResponse(txID, stunAttr(attrXorMapped, familyVal))); ok {
		t.Fatal("未知地址族不应解析成功")
	}

	// 没有地址属性
	if _, _, ok := parseMapped(stunResponse(txID, stunAttr(0x8022, []byte("hi")))); ok {
		t.Fatal("没有地址属性不应解析成功")
	}

	// IPv6 XOR 属性长度不足
	shortV6 := make([]byte, 8)
	shortV6[1] = 0x02
	if _, _, ok := parseMapped(stunResponse(txID, stunAttr(attrXorMapped, shortV6))); ok {
		t.Fatal("IPv6 属性长度不足不应解析成功")
	}
}

// 确认 STUN 事务 ID 长度与报文构造一致（防止 helper 与实现漂移）。
func TestBuildBindingRequest(t *testing.T) {
	txID := testTxID()
	req := buildBindingRequest(txID)
	if !bytes.Equal(req[8:20], txID) {
		t.Fatal("事务 ID 未写入请求")
	}
	if !isSTUN(req) {
		t.Fatal("请求未被识别为 STUN")
	}
	if got := stunTxID(req); got == "" {
		t.Fatal("事务 ID 解析为空")
	}
}
