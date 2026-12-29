package agent

import (
	"io"
	"runtime"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"strings"
	"time"
)

// 回放（replayer.py 移植，设计 §3 回放段）。
// 发送层注入（replaySendFn）：Linux AF_PACKET 真实现待接（同 capture）；
// 方向判定 if/elif 链（hint 失配不回退）；对称换向；IPv4↔IPv6 互转（半成品 ICMP 照抄）；
// 非 IP 帧跳过；ts_divisor 按 magic；max(orig_len,60) 字节统计；两级限速。

// replaySendFn 按方向发包（iface, pkt）；注入点。
var replaySendFn = func(iface string, pkt []byte) error {
	return errors.New("AF_PACKET 发送未启用（需 Linux + CAP_NET_RAW）")
}

// replayPrepareFn 对齐 Python replay_files 开头的 _setup_sockets()：发送层整体不可用时
// 立即报错（dt0 → {"status":"error"}），而不是逐包失败却回一份"看着健康"的空 stats
// （Python 此时 total_packets 也不会增长，因为异常在循环之前抛出）。
var replayPrepareFn = func(upIface, downIface string) error {
	return errors.New("AF_PACKET 发送未启用（需 Linux + CAP_NET_RAW）")
}

// ---- 五元组与流表 ----

type tuple5 struct {
	// 流键不含 MAC：回程报文经网关/路由时 MAC 会改变，若把 MAC 放进流键，
	// 对称流反查会失配导致回程被误判为 uplink。
	ipSrc, ipDst string
	sport, dport uint16
	proto        string // TCP/UDP/OTHER
}

type flowInfo5 struct {
	direction          string
	firstSeen          float64
	modIpSrc, modIpDst string
	modSport, modDport uint16
}

// replayer 单次回放会话（对齐 PcapReplayer 实例）。
type replayer struct {
	upIface, downIface     string
	upVlan, downVlan       *uint16
	mbps                   float64
	forceIpSrc, forceIpDst *string
	forceSport, forceDport *uint16
	forceBuildFlow         bool
	clientHint, serverHint *string

	flowTable map[tuple5Key]*flowInfo5
	flowCount int
	// 统计
	totalFiles, totalPackets int
	totalBytes               int
	upPackets, upBytes       int
	downPackets, downBytes   int
	startTime, endTime       float64
	deadline                 time.Time // 零值 = 不限时（方案 §6.2 timeout_s）
	replayTimedOut           bool      // 包循环内到点：真停并让 replayFiles 回 timeout
}

type tuple5Key struct {
	a, b  tuple5
	proto string
}

func (r *replayer) directionless() bool {
	return r.upIface == r.downIface && r.upVlanEq() && r.upIface != ""
}

func (r *replayer) upVlanEq() bool {
	if r.upVlan == nil && r.downVlan == nil {
		return true
	}
	return r.upVlan != nil && r.downVlan != nil && *r.upVlan == *r.downVlan
}

func (r *replayer) noTupleMod() bool {
	return r.forceIpSrc == nil && r.forceIpDst == nil && r.forceSport == nil && r.forceDport == nil
}

// reversedKey 反向五元组（不含 MAC，兼容回程 MAC 改变）。
func reversedKey(k tuple5Key, t tuple5) tuple5Key {
	rev := t
	rev.ipSrc, rev.ipDst = t.ipDst, t.ipSrc
	rev.sport, rev.dport = t.dport, t.sport
	return tuple5Key{a: rev, proto: k.proto}
}

func flowKey(t tuple5) tuple5Key { return tuple5Key{a: t, proto: t.proto} }

func mirror(t tuple5) tuple5 { return t }

// getDirection if/elif 链（复刻：hint 双设失配 → 默认 uplink，不回退 SYN）。
func (r *replayer) getDirection(key tuple5Key, t tuple5, flags byte, ts float64) string {
	if fi, ok := r.flowTable[key]; ok {
		return fi.direction
	}
	direction := "uplink"
	if r.clientHint != nil && *r.clientHint != "" && r.serverHint != nil && *r.serverHint != "" {
		if t.ipSrc == *r.clientHint && t.ipDst == *r.serverHint {
			direction = "uplink"
		} else if t.ipSrc == *r.serverHint && t.ipDst == *r.clientHint {
			direction = "downlink"
		} else {
			log.Printf("[WARN] 流的IP与客户端/服务器提示不匹配。尝试其他判断。")
		}
	} else if t.proto == "TCP" && flags&0x02 != 0 && flags&0x10 == 0 {
		direction = "uplink"
	} else {
		rev := reversedKey(key, t)
		if fi, ok := r.flowTable[rev]; ok {
			if fi.direction == "uplink" {
				direction = "downlink"
			} else if fi.direction == "downlink" {
				direction = "uplink"
			}
		}
	}
	r.flowTable[key] = &flowInfo5{direction: direction, firstSeen: ts}
	// 双向新流计数（反向键不在表 = 新双向流）
	rk := reversedKey(key, t)
	if _, ok := r.flowTable[rk]; !ok {
		r.flowCount++
	}
	return direction
}

// ---- 帧解析 ----

func parseVLANID(payload []byte) (vlan uint16, ethType uint16, rest []byte, ok bool) {
	if len(payload) < 4 {
		return 0, 0, nil, false
	}
	vlan = binary.BigEndian.Uint16(payload[:2]) & 0x0FFF
	ethType = binary.BigEndian.Uint16(payload[2:4])
	return vlan, ethType, payload[4:], true
}

// ipParse 返回 (ver, src, dst, proto, trans, ok)。
func ipParse(payload []byte) (int, string, string, byte, []byte) {
	if len(payload) < 1 {
		return 0, "", "", 0, nil
	}
	switch payload[0] >> 4 {
	case 4:
		if len(payload) < 20 {
			return 0, "", "", 0, nil
		}
		ihl := int(payload[0]&0x0F) * 4
		if ihl < 20 || ihl > len(payload) {
			return 4, "", "", 0, nil
		}
		return 4, ip4Str(payload[12:16]), ip4Str(payload[16:20]), payload[9], payload[ihl:]
	case 6:
		if len(payload) < 40 {
			return 0, "", "", 0, nil
		}
		nh, off, ok := ipv6UpperLayer(payload)
		if !ok {
			return 6, ipv6String(payload[8:24]), ipv6String(payload[24:40]), payload[6], nil
		}
		return 6, ipv6String(payload[8:24]), ipv6String(payload[24:40]), nh, payload[off:]
	}
	return 0, "", "", 0, nil
}

// ipv6UpperLayer 沿 IPv6 扩展头链找到上层协议号与传输层起始偏移。
func ipv6UpperLayer(payload []byte) (nh byte, off int, ok bool) {
	if len(payload) < 40 {
		return 0, 0, false
	}
	nh = payload[6]
	off = 40
	for i := 0; i < 16; i++ {
		switch nh {
		case 0, 43, 60, 135, 140, 253, 254:
			if off+2 > len(payload) {
				return 0, 0, false
			}
			next := payload[off]
			hdrLen := int(payload[off+1]+1) * 8
			if off+hdrLen > len(payload) {
				return 0, 0, false
			}
			nh = next
			off += hdrLen
		case 44: // Fragment 头：RFC 8200 固定 8 字节
			if off+8 > len(payload) {
				return 0, 0, false
			}
			nh = payload[off]
			off += 8
		case 108: // IPComp：固定 4 字节头
			if off+4 > len(payload) {
				return 0, 0, false
			}
			nh = payload[off]
			off += 4
		default:
			return nh, off, true
		}
	}
	return 0, 0, false
}

// ipv6FragmentOffset 返回 payload 中 IPv6 Fragment 扩展头的分片字节偏移。
func ipv6FragmentOffset(payload []byte) (offsetBytes int, isFrag bool, ok bool) {
	if len(payload) < 40 {
		return 0, false, false
	}
	nh := payload[6]
	off := 40
	for i := 0; i < 16; i++ {
		switch nh {
		case 0, 43, 60, 135, 140, 253, 254:
			if off+2 > len(payload) {
				return 0, false, false
			}
			next := payload[off]
			hdrLen := int(payload[off+1]+1) * 8
			if off+hdrLen > len(payload) {
				return 0, false, false
			}
			nh = next
			off += hdrLen
		case 44:
			if off+8 > len(payload) {
				return 0, false, false
			}
			fragOff := int(binary.BigEndian.Uint16(payload[off+2:])) & 0xFFF8
			return fragOff, true, true
		case 108:
			if off+4 > len(payload) {
				return 0, false, false
			}
			nh = payload[off]
			off += 4
		default:
			return 0, false, true
		}
	}
	return 0, false, false
}

func ip4Str(b []byte) string { return net.IP(b).String() }

// transport sport/dport/flags。
func transportParse(proto byte, trans []byte) (uint16, uint16, byte) {
	if (proto == 6 || proto == 17) && len(trans) >= 4 { // SCTP 不解析（Python 仅 6/17，键为 0）
		sport := binary.BigEndian.Uint16(trans)
		dport := binary.BigEndian.Uint16(trans[2:])
		var flags byte
		if proto == 6 && len(trans) > 13 {
			flags = trans[13]
		}
		return sport, dport, flags
	}
	return 0, 0, 0
}

// ---- 改写与校验和 ----

func ipChecksum(hdr []byte) uint16 {
	sum := checksumBytes(hdr)
	return sum
}

func checksumBytes(data []byte) uint16 {
	var sum uint32
	for i := 0; i < len(data); i += 2 {
		if i+1 < len(data) {
			sum += uint32(data[i])<<8 | uint32(data[i+1])
		} else {
			sum += uint32(data[i]) << 8
		}
	}
	for sum>>16 != 0 {
		sum = (sum >> 16) + (sum & 0xFFFF)
	}
	return ^uint16(sum)
}

// tcpChecksum 伪头 + 段（IPv4/IPv6 通用，proto 即 next header）。
func tcpChecksum(ipHdr, trans []byte) uint16 {
	var pseudo []byte
	if ipHdr[0]>>4 == 4 {
		pseudo = append([]byte{}, ipHdr[12:20]...)
		pseudo = append(pseudo, 0, ipHdr[9])
		pseudo = append(pseudo, byte(len(trans)>>8), byte(len(trans)))
	} else {
		pseudo = append([]byte{}, ipHdr[8:24]...)
		l := make([]byte, 4)
		binary.BigEndian.PutUint32(l, uint32(len(trans)))
		pseudo = append(pseudo, l...)
		pseudo = append(pseudo, 0, 0, 0, ipHdr[6])
	}
	full := append(pseudo, trans...)
	if len(full)%2 != 0 {
		full = append(full, 0)
	}
	return checksumBytes(full)
}

// tcpChecksumUpper 按指定上层协议号计算 TCP/UDP 校验和（IPv6 带扩展头时 upperProto 为 6/17）。
func tcpChecksumUpper(ipHdr, upperLayer []byte, upperProto byte) uint16 {
	var pseudo []byte
	if ipHdr[0]>>4 == 4 {
		pseudo = append([]byte{}, ipHdr[12:20]...)
		pseudo = append(pseudo, 0, upperProto)
		pseudo = append(pseudo, byte(len(upperLayer)>>8), byte(len(upperLayer)))
	} else {
		pseudo = append([]byte{}, ipHdr[8:24]...)
		pseudo = append(pseudo, ipHdr[24:40]...)
		l := make([]byte, 4)
		binary.BigEndian.PutUint32(l, uint32(len(upperLayer)))
		pseudo = append(pseudo, l...)
		pseudo = append(pseudo, 0, 0, 0, upperProto)
	}
	full := append(pseudo, upperLayer...)
	if len(full)%2 != 0 {
		full = append(full, 0)
	}
	return checksumBytes(full)
}

// buildModifiedPacket 五元组改写（IPv4↔IPv4 完整；v4↔v6 互转含 ICMP 半成品照抄）。
// 返回 nil = 原样（无法处理）。
//
// 带 VLAN 标签的帧先剥标签再解析 IP（对齐 Python modify_packet replayer.py:585-589
// 先 parse_vlan 再取 payload——漏剥会让 force_ip_* 对 VLAN 包静默失效，评审 N11）。
// 整段 panic 兜底转 nil（对齐 Python except Exception → return eth_bytes，评审 N20）。
// buildModifiedPacket 五元组改写（IPv4/IPv6，含 VLAN 保留、分片保护、IPv6 扩展头跳过）。
// 返回 nil = 原样发送。
func buildModifiedPacket(ethBytes []byte, modSrc, modDst *string, modSport, modDport *uint16) (out []byte) {
	defer func() {
		if r := recover(); r != nil {
			out = nil
		}
	}()
	if len(ethBytes) < 14 {
		return nil
	}
	// 保持内部函数契约：剥除 VLAN 标签后返回 [dstMAC|srcMAC|innerEthType|IP...]，
	// VLAN 标签的保留/覆盖统一由 replayFile 末尾 addOrModifyVLAN 决定。
	ethType := binary.BigEndian.Uint16(ethBytes[12:14])
	if ethType == 0x8100 || ethType == 0x88a8 {
		if len(ethBytes) < 18 {
			return nil
		}
		ethType = binary.BigEndian.Uint16(ethBytes[16:18])
	}
	payloadStart := 14
	if binary.BigEndian.Uint16(ethBytes[12:14]) == 0x8100 || binary.BigEndian.Uint16(ethBytes[12:14]) == 0x88a8 {
		payloadStart = 18
	}
	prefix := make([]byte, 14)
	copy(prefix[:12], ethBytes[:12])
	binary.BigEndian.PutUint16(prefix[12:14], ethType)
	payload := ethBytes[payloadStart:]
	if ethType != 0x0800 && ethType != 0x86DD {
		return nil
	}
	if len(payload) < 1 {
		return nil
	}
	ver := payload[0] >> 4
	if ver == 4 && len(payload) < 20 {
		return nil
	}
	if ver == 6 && len(payload) < 40 {
		return nil
	}
	srcIs4 := modSrc != nil && net.ParseIP(*modSrc).To4() != nil && isIPv4Literal(*modSrc)
	dstIs4 := modDst != nil && isIPv4Literal(*modDst)
	srcIs6 := modSrc != nil && !srcIs4
	dstIs6 := modDst != nil && !dstIs4

	// ---- IPv4 本族改写 ----
	if ver == 4 && (srcIs4 || dstIs4 || modSport != nil || modDport != nil) {
		ihl := int(payload[0]&0x0F) * 4
		if ihl < 20 || ihl > len(payload) {
			return nil
		}
		ipHdr := append([]byte{}, payload[:ihl]...)
		trans := append([]byte{}, payload[ihl:]...)
		proto := ipHdr[9]
		fragField := binary.BigEndian.Uint16(ipHdr[6:8])
		fragOffset := fragField & 0x1FFF
		moreFrags := fragField&0x2000 != 0
		// 分片包保护：非首片无传输层头、首片数据不完整，只改 IP 地址与 IP 头校验和。
		isFragmented := fragOffset != 0 || moreFrags
		if modSrc != nil && srcIs4 {
			copy(ipHdr[12:16], net.ParseIP(*modSrc).To4())
		}
		if modDst != nil && dstIs4 {
			copy(ipHdr[16:20], net.ParseIP(*modDst).To4())
		}
		if !isFragmented {
			if proto == 6 || proto == 17 || proto == 132 {
				if !rewritePorts(trans, modSport, modDport) {
					return nil
				}
			}
			if proto == 6 || proto == 17 {
				off := 16
				if proto == 17 {
					off = 6
				}
				if off+2 <= len(trans) {
					trans[off], trans[off+1] = 0, 0
					binary.BigEndian.PutUint16(trans[off:], tcpChecksum(ipHdr, trans))
				}
			} else if proto == 1 && len(trans) >= 4 {
				trans[2], trans[3] = 0, 0
				binary.BigEndian.PutUint16(trans[2:], checksumBytes(trans))
			}
		}
		ipHdr[10], ipHdr[11] = 0, 0
		binary.BigEndian.PutUint16(ipHdr[10:], checksumBytes(ipHdr))
		out = make([]byte, 0, len(prefix)+len(ipHdr)+len(trans))
		out = append(out, prefix...)
		out = append(out, ipHdr...)
		out = append(out, trans...)
		return out
	}

	// ---- IPv6 本族改写（跳过扩展头）----
	if ver == 6 && (srcIs6 || dstIs6 || modSport != nil || modDport != nil) {
		ipHdr := append([]byte{}, payload[:40]...)
		if modSrc != nil && srcIs6 {
			copy(ipHdr[8:24], net.ParseIP(*modSrc).To16())
		}
		if modDst != nil && dstIs6 {
			copy(ipHdr[24:40], net.ParseIP(*modDst).To16())
		}
		fragOffBytes, isFrag, fragOK := ipv6FragmentOffset(payload)
		fragNonFirst := fragOK && isFrag && fragOffBytes != 0
		fragFirstPartial := fragOK && isFrag && isFragFlagSet(payload)
		if fragNonFirst || fragFirstPartial {
			// 分片保护：只改 IP 地址
			out = make([]byte, 0, len(prefix)+40+len(payload)-40)
			out = append(out, prefix...)
			out = append(out, ipHdr...)
			out = append(out, payload[40:]...)
			return out
		}
		upperNh, off, ok := ipv6UpperLayer(payload)
		if !ok {
			return nil
		}
		extRel := off - 40
		upperLayer := append([]byte{}, payload[off:]...)
		if upperNh == 6 || upperNh == 17 || upperNh == 132 {
			if !rewritePorts(upperLayer, modSport, modDport) {
				return nil
			}
		}
		body := make([]byte, 0, off-40+len(upperLayer))
		body = append(body, payload[40:off]...)
		body = append(body, upperLayer...)
		if upperNh == 6 || upperNh == 17 {
			cOff := extRel + 16
			if upperNh == 17 {
				cOff = extRel + 6
			}
			if cOff+2 <= len(body) {
				body[cOff], body[cOff+1] = 0, 0
				csumLayer := body[extRel:]
				binary.BigEndian.PutUint16(body[cOff:], tcpChecksumUpper(ipHdr, csumLayer, upperNh))
			}
		} else if upperNh == 58 {
			if extRel+4 <= len(body) {
				body[extRel+2], body[extRel+3] = 0, 0
				icmpLayer := body[extRel:]
				ph := append(append([]byte{}, ipHdr[8:24]...), ipHdr[24:40]...)
				ph = append(ph, byte(len(icmpLayer)>>24), byte(len(icmpLayer)>>16), byte(len(icmpLayer)>>8), byte(len(icmpLayer)))
				ph = append(ph, 0, 0, 0, 58)
				full := append(ph, icmpLayer...)
				if len(full)%2 != 0 {
					full = append(full, 0)
				}
				binary.BigEndian.PutUint16(body[extRel+2:], checksumBytes(full))
			}
		}
		out = make([]byte, 0, len(prefix)+40+len(body))
		out = append(out, prefix...)
		out = append(out, ipHdr...)
		out = append(out, body...)
		return out
	}

	// ---- 跨族转换 ----
	if ver == 6 && (srcIs4 || dstIs4) {
		nh := payload[6]
		if nh != 6 && nh != 17 && nh != 132 && nh != 58 {
			return nil
		}
		upper := append([]byte{}, payload[40:]...)
		if nh == 6 || nh == 17 || nh == 132 {
			if len(upper) < 4 {
				return nil
			}
			sport, dport := binary.BigEndian.Uint16(upper), binary.BigEndian.Uint16(upper[2:])
			if modSport != nil {
				sport = *modSport
			}
			if modDport != nil {
				dport = *modDport
			}
			binary.BigEndian.PutUint16(upper, sport)
			binary.BigEndian.PutUint16(upper[2:], dport)
		}
		v4 := make([]byte, 20)
		v4[0] = 0x45
		binary.BigEndian.PutUint16(v4[2:], uint16(20+len(upper)))
		v4[8] = 64
		v4[9] = nh
		if modSrc != nil {
			copy(v4[12:16], net.ParseIP(*modSrc).To4())
		} else {
			copy(v4[12:16], src4FromMapped(payload[8:24]))
		}
		if modDst != nil {
			copy(v4[16:20], net.ParseIP(*modDst).To4())
		} else {
			copy(v4[16:20], dst4FromMapped(payload[24:40]))
		}
		if nh == 6 || nh == 17 {
			off := 16
			if nh == 17 {
				off = 6
			}
			if off+2 <= len(upper) {
				upper[off], upper[off+1] = 0, 0
				binary.BigEndian.PutUint16(upper[off:], tcpChecksum(v4, upper))
			}
		}
		v4[10], v4[11] = 0, 0
		binary.BigEndian.PutUint16(v4[10:], checksumBytes(v4))
		out = make([]byte, 0, len(prefix)+20+len(upper))
		out = append(out, prefix...)
		out = append(out, v4...)
		out = append(out, upper...)
		return out
	}
	if ver == 4 && (srcIs6 || dstIs6) {
		ihl := int(payload[0]&0x0F) * 4
		if ihl < 20 || ihl > len(payload) {
			return nil
		}
		proto := payload[9]
		if proto != 6 && proto != 17 && proto != 132 && proto != 1 {
			return nil
		}
		upper := append([]byte{}, payload[ihl:]...)
		if proto == 6 || proto == 17 || proto == 132 {
			if len(upper) < 4 {
				return nil
			}
			sport, dport := binary.BigEndian.Uint16(upper), binary.BigEndian.Uint16(upper[2:])
			if modSport != nil {
				sport = *modSport
			}
			if modDport != nil {
				dport = *modDport
			}
			binary.BigEndian.PutUint16(upper, sport)
			binary.BigEndian.PutUint16(upper[2:], dport)
		}
		v6 := make([]byte, 40)
		v6[0] = 0x60
		binary.BigEndian.PutUint16(v6[4:], uint16(len(upper)))
		v6[6] = proto
		v6[7] = 64
		if modSrc != nil {
			copy(v6[8:24], net.ParseIP(*modSrc).To16())
		} else {
			copy(v6[8:24], mappedFrom4(payload[12:16]))
		}
		if modDst != nil {
			copy(v6[24:40], net.ParseIP(*modDst).To16())
		} else {
			copy(v6[24:40], mappedFrom4(payload[16:20]))
		}
		if proto == 6 || proto == 17 {
			off := 16
			if proto == 17 {
				off = 6
			}
			if off+2 <= len(upper) {
				upper[off], upper[off+1] = 0, 0
				binary.BigEndian.PutUint16(upper[off:], tcpChecksum(v6, upper))
			}
		}
		out = make([]byte, 0, len(prefix)+40+len(upper))
		out = append(out, prefix...)
		out = append(out, v6...)
		out = append(out, upper...)
		return out
	}
	return nil
}

func isFragFlagSet(payload []byte) bool {
	if len(payload) < 40 {
		return false
	}
	nh := payload[6]
	off := 40
	for i := 0; i < 16; i++ {
		switch nh {
		case 0, 43, 60, 135, 140, 253, 254:
			if off+2 > len(payload) {
				return false
			}
			next := payload[off]
			hdrLen := int(payload[off+1]+1) * 8
			if off+hdrLen > len(payload) {
				return false
			}
			nh = next
			off += hdrLen
		case 44:
			if off+3 > len(payload) {
				return false
			}
			return binary.BigEndian.Uint16(payload[off+2:])&1 != 0
		default:
			return false
		}
	}
	return false
}

// rewritePorts 改写传输层前 4 字节的源/目的端口。
// 返回 false = 传输层过短，调用方原样返回整包（对齐 Python 整段 try/except → eth_bytes）。
// Python 用 bytearray 切片赋值，短包会自动扩展字节串；这里不扩展——返回 nil 走原包，
// 与 Python `except Exception → return eth_bytes` 的可观察结果一致。
func rewritePorts(trans []byte, modSport, modDport *uint16) bool {
	need := 0
	if modSport != nil {
		need = 2
	}
	if modDport != nil {
		need = 4
	}
	if len(trans) < need {
		return false
	}
	if modSport != nil {
		binary.BigEndian.PutUint16(trans, *modSport)
	}
	if modDport != nil {
		binary.BigEndian.PutUint16(trans[2:], *modDport)
	}
	return true
}

// src4FromMapped/mappedFrom4 跨族缺省地址（Python 用 force 值或失败原样；此处尽力映射）。
func src4FromMapped(b []byte) []byte {
	if is4in6(b) {
		return b[12:16]
	}
	return net.ParseIP("0.0.0.0").To4()
}

func dst4FromMapped(b []byte) []byte {
	if is4in6(b) {
		return b[12:16]
	}
	return net.ParseIP("0.0.0.0").To4()
}

func mappedFrom4(b []byte) []byte {
	out := make([]byte, 16)
	out[10], out[11] = 0xFF, 0xFF
	copy(out[12:], b)
	return out
}

func isIPv4Literal(s string) bool {
	ip := net.ParseIP(s)
	return ip != nil && ip.To4() != nil && strings.Count(s, ":") == 0
}

// addOrModifyVLAN vlan nil → 原样；已有 8100 → 换 TCI；否则插入。
func addOrModifyVLAN(eth []byte, vlan *uint16) []byte {
	if vlan == nil || len(eth) < 14 {
		return eth
	}
	out := make([]byte, 0, len(eth)+4)
	out = append(out, eth[:12]...)
	if binary.BigEndian.Uint16(eth[12:14]) == 0x8100 {
		var t [4]byte
		binary.BigEndian.PutUint16(t[:2], 0x8100)
		binary.BigEndian.PutUint16(t[2:], *vlan)
		out = append(out, t[:]...)
		out = append(out, eth[16:]...) // 已有标签：剥旧 TCI 留内层 ethertype
	} else {
		var t [6]byte
		binary.BigEndian.PutUint16(t[:2], 0x8100)
		binary.BigEndian.PutUint16(t[2:], *vlan)
		copy(t[4:], eth[12:14])
		out = append(out, t[:]...)
		out = append(out, eth[14:]...)
	}
	return out
}

// ---- 主流程 ----

// replayFiles dt0 入口（对齐 replay_files + handlers dt0 校验）。
func replayFiles(payload []byte) ([]byte, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(payload, &raw); err != nil {
		return nil, err
	}
	allowed := map[string]bool{
		"pcaps": true, "uplink_iface": true, "downlink_iface": true,
		"uplink_vlan": true, "downlink_vlan": true, "mbps": true,
		"force_ip_src": true, "force_ip_dst": true, "force_sport": true, "force_dport": true,
		"force_build_flow": true, "client_ip_hint": true, "server_ip_hint": true,
		"enable_pcap_cache": true, "pcap_cache_dir": true, "verbose": true,
		"timeout_s": true, // 桥侧可选（方案 §6.2）：到点回 timeout 回执，Python 原客户端不发
	}
	for k := range raw {
		if !allowed[k] {
			return dt0Error(fmt.Errorf("PcapReplayer() got an unexpected keyword argument '%s'", k)), nil
		}
	}
	if len(raw["pcaps"]) == 0 || len(raw["uplink_iface"]) == 0 || len(raw["downlink_iface"]) == 0 ||
		string(raw["pcaps"]) == "null" || string(raw["uplink_iface"]) == "null" || string(raw["downlink_iface"]) == "null" ||
		string(raw["pcaps"]) == "" || string(raw["uplink_iface"]) == `""` || string(raw["downlink_iface"]) == `""` {
		return json.Marshal(map[string]string{
			"status":  "error",
			"message": "Missing required parameters: uplink_iface or downlink_iface",
		})
	}
	var req struct {
		Pcaps      []string `json:"pcaps"`
		UpIface    string   `json:"uplink_iface"`
		DownIface  string   `json:"downlink_iface"`
		UpVlan     *uint16  `json:"uplink_vlan"`
		DownVlan   *uint16  `json:"downlink_vlan"`
		Mbps       float64  `json:"mbps"`
		ForceIpSrc *string  `json:"force_ip_src"`
		ForceIpDst *string  `json:"force_ip_dst"`
		ForceSport *uint16  `json:"force_sport"`
		ForceDport *uint16  `json:"force_dport"`
		ForceBuild bool     `json:"force_build_flow"`
		ClientHint *string  `json:"client_ip_hint"`
		ServerHint *string  `json:"server_ip_hint"`
	}
	if err := json.Unmarshal(payload, &req); err != nil {
		return dt0Error(err), nil
	}
	r := &replayer{
		upIface: req.UpIface, downIface: req.DownIface,
		upVlan: req.UpVlan, downVlan: req.DownVlan, mbps: req.Mbps,
		forceIpSrc: req.ForceIpSrc, forceIpDst: req.ForceIpDst,
		forceSport: req.ForceSport, forceDport: req.ForceDport,
		forceBuildFlow: req.ForceBuild, clientHint: req.ClientHint, serverHint: req.ServerHint,
		flowTable: map[tuple5Key]*flowInfo5{},
	}
	// timeout_s>0：到点停止回放并回结构化超时（方案 §6.2 第 3 条）。
	// 回放是 Go 进程内的循环，没有子进程可杀，停循环即"真停"。
	if rawTimeout, has := raw["timeout_s"]; has && string(rawTimeout) != "null" {
		var ts float64
		if json.Unmarshal(rawTimeout, &ts) == nil && ts > 0 {
			r.deadline = time.Now().Add(time.Duration(ts) * time.Second)
		}
	}
	// enable_pcap_cache 当前版本不支持，显式报错避免调用方误以为生成了缓存包文件。
	if rawCache, has := raw["enable_pcap_cache"]; has {
		var cacheEnabled bool
		if err := json.Unmarshal(rawCache, &cacheEnabled); err == nil && cacheEnabled {
			return dt0Error(fmt.Errorf("enable_pcap_cache=true 当前版本不支持，请勿开启")), nil
		}
	}
	// 批量发送前置校验：所有 pcap 文件必须存在且全局头格式合法，任一不合法则 0 包发出直接报错。
	for _, pf := range req.Pcaps {
		if err := preflightPcap(pf); err != nil {
			return dt0Error(err), nil
		}
	}
	if err := replayPrepareFn(req.UpIface, req.DownIface); err != nil {
		return dt0Error(err), nil // 对应 Python _setup_sockets() 异常 → except → error JSON
	}
	now := time.Now()
	r.startTime = float64(now.UnixNano()) / 1e9
	// 全局字节配额限速器：以启动时刻为锚点，按累计发送字节推算理论发送完成时刻，
	// 跨文件连续不重置、不累加睡眠误差（消除 time.Sleep 粒度抖动）。
	pacerStart := now
	for _, f := range req.Pcaps {
		if deadlineExpiredAt(r.deadline) {
			return dt0Timeout(statsSoFar(r)), nil
		}
		pkts, _, ferr := r.replayFile(f, pacerStart)
		if ferr != nil {
			return dt0Error(ferr), nil
		}
		if r.replayTimedOut {
			r.totalFiles++
			r.totalPackets += pkts
			return dt0Timeout(statsSoFar(r)), nil
		}
		r.totalFiles++
		r.totalPackets += pkts
	}
	r.endTime = float64(time.Now().UnixNano()) / 1e9
	r.endTime = nowSec()
	dur := r.endTime - r.startTime
	actual := 0.0
	if dur > 0 {
		actual = float64(r.totalBytes) * 8 / 1e6 / dur
	}
	stats := replayStats{
		TotalFiles: r.totalFiles, TotalPackets: r.totalPackets, TotalBytes: r.totalBytes,
		UplinkPackets: r.upPackets, UplinkBytes: r.upBytes,
		DownlinkPackets: r.downPackets, DownlinkBytes: r.downBytes,
		FlowCount: r.flowCount, DurationSeconds: round2(dur),
		TargetMbps: r.mbps, ActualMbps: round2(actual),
	}
	return json.Marshal(stats)
}

// replayStats 键序对齐 Python 字典插入序。
type replayStats struct {
	TotalFiles      int     `json:"total_files"`
	TotalPackets    int     `json:"total_packets"`
	TotalBytes      int     `json:"total_bytes"`
	UplinkPackets   int     `json:"uplink_packets"`
	UplinkBytes     int     `json:"uplink_bytes"`
	DownlinkPackets int     `json:"downlink_packets"`
	DownlinkBytes   int     `json:"downlink_bytes"`
	FlowCount       int     `json:"flow_count"`
	DurationSeconds float64 `json:"duration_seconds"`
	TargetMbps      float64 `json:"target_mbps"`
	ActualMbps      float64 `json:"actual_mbps"`
}

func round2(f float64) float64 { return float64(int(f*100+0.5*sign(f))) / 100 }
func sign(f float64) float64 {
	if f < 0 {
		return -1
	}
	return 1
}

// dt0Timeout 回放超时回执：status=timeout + 已发统计 + killed/verified。
func dt0Timeout(stats replayStats) []byte {
	out, _ := json.Marshal(map[string]any{
		"status": "timeout", "message": "回放超时，已停止发包",
		"timeout": true, "killed": true, "verified": true, "stats": stats,
	})
	return out
}

// deadlineExpiredAt 零值 deadline = 不限时。
func deadlineExpiredAt(d time.Time) bool {
	return !d.IsZero() && time.Now().After(d)
}

func statsSoFar(r *replayer) replayStats {
	dur := nowSec() - r.startTime
	actual := 0.0
	if dur > 0 {
		actual = float64(r.totalBytes) * 8 / 1e6 / dur
	}
	return replayStats{
		TotalFiles: r.totalFiles, TotalPackets: r.totalPackets, TotalBytes: r.totalBytes,
		UplinkPackets: r.upPackets, UplinkBytes: r.upBytes,
		DownlinkPackets: r.downPackets, DownlinkBytes: r.downBytes,
		FlowCount: r.flowCount, DurationSeconds: round2(dur),
		TargetMbps: r.mbps, ActualMbps: round2(actual),
	}
}

// dt0Error {"status":"error","message":str(e)}（Python dt0 try/except 语义）。
func dt0Error(err error) []byte {
	out, _ := json.Marshal(map[string]string{"status": "error", "message": err.Error()})
	return out
}

// preflightPcap 校验文件存在且 pcap 全局头（24B）合法、大小端/时间精度可识别。
func preflightPcap(path string) error {
	fi, err := os.Stat(path)
	if err != nil || fi.IsDir() {
		return fmt.Errorf("pcap不存在：%s", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("pcap不存在：%s", path)
	}
	defer f.Close()
	g := make([]byte, 24)
	if _, err := io.ReadFull(f, g); err != nil {
		return fmt.Errorf("pcap 全局头不完整：%s", path)
	}
	if _, _, err := pcapFormatOf(g[:4]); err != nil {
		return fmt.Errorf("%v：%s", err, path)
	}
	return nil
}

func pcapFormatOf(magicBytes []byte) (order binary.ByteOrder, divisor float64, err error) {
	switch string(magicBytes) {
	case "\xd4\xc3\xb2\xa1":
		return binary.LittleEndian, 1e6, nil
	case "\xa1\xb2\xc3\xd4":
		return binary.BigEndian, 1e6, nil
	case "\x4d\x3c\xb2\xa1":
		return binary.LittleEndian, 1e9, nil
	case "\xa1\xb2\x3c\x4d":
		return binary.BigEndian, 1e9, nil
	default:
		return nil, 0, fmt.Errorf("非法 pcap magic 0x%x", magicBytes)
	}
}

// preciseWaitUntil 睡到目标时刻：剩余 >200µs 时先 time.Sleep，最后 200µs 自旋到点，
// 规避 Go 定时器毫秒级粒度导致的每包多睡 ~1ms 问题。
func preciseWaitUntil(target time.Time) {
	for {
		rem := time.Until(target)
		if rem <= 0 {
			return
		}
		if rem > 250*time.Microsecond {
			time.Sleep(rem - 200*time.Microsecond)
		} else {
			runtime.Gosched()
		}
	}
}

// replayFile 单文件回放，返回 (packets, 累计字节, err)。
func (r *replayer) replayFile(path string, pacerStart time.Time) (int, int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, r.totalBytes, fmt.Errorf("pcap不存在：%s", path)
	}
	defer f.Close()
	g := make([]byte, 24)
	if _, err := io.ReadFull(f, g); err != nil {
		return 0, r.totalBytes, fmt.Errorf("pcap 全局头不完整：%s", path)
	}
	order, divisor, err := pcapFormatOf(g[:4])
	if err != nil {
		return 0, r.totalBytes, fmt.Errorf("%v：%s", err, path)
	}
	packets := 0
	perPktBits := float64(r.mbps) * 1e6
	hdr := make([]byte, 16)
	for {
		nRead, err := io.ReadFull(f, hdr)
		if err == io.EOF && nRead == 0 {
			break // 文件正常结束
		}
		if err != nil {
			return packets, r.totalBytes, fmt.Errorf("pcap 记录头截断：%s", path)
		}
		sec := order.Uint32(hdr)
		frac := order.Uint32(hdr[4:])
		incl := int(order.Uint32(hdr[8:]))
		origLen := int(order.Uint32(hdr[12:]))
		if incl <= 0 || incl > 1<<24 {
			return packets, r.totalBytes, fmt.Errorf("pcap 非法包长 %d：%s", incl, path)
		}
		pkt := make([]byte, incl)
		if _, err := io.ReadFull(f, pkt); err != nil {
			return packets, r.totalBytes, fmt.Errorf("pcap 记录体截断：%s", path)
		}
		ts := float64(sec) + float64(frac)/divisor

		// 解析：eth → VLAN（含 QinQ）→ IP；非 IP 保持 Python 兼容跳过
		if len(pkt) < 14 {
			continue
		}
		ethType := binary.BigEndian.Uint16(pkt[12:14])
		payload := pkt[14:]
		for i := 0; i < 2 && (ethType == 0x8100 || ethType == 0x88a8); i++ {
			_, et, rest, ok := parseVLANID(payload)
			if !ok {
				break
			}
			ethType = et
			payload = rest
		}
		if ethType != 0x0800 && ethType != 0x86DD {
			continue
		}
		ver, ipSrc, ipDst, proto, trans := ipParse(payload)
		if ver == 0 || ipSrc == "" {
			continue
		}

		var direction string
		var key tuple5Key
		// 无方向模式（单接口同 VLAN）且无强制改写且不强制建流：按原行为全走上行、不建流
		if r.directionless() && r.noTupleMod() && !r.forceBuildFlow {
			direction = "uplink"
			key = tuple5Key{}
		} else {
			// 非首片没有传输层端口，五元组端口记 0，避免把载荷数据误读为端口号建出伪流
			nonFirstFrag := isNonFirstFragment(ver, payload)
			sport, dport, flags := uint16(0), uint16(0), byte(0)
			if !nonFirstFrag {
				sport, dport, flags = transportParse(proto, trans)
			}
			protoName := "OTHER"
			if proto == 6 {
				protoName = "TCP"
			} else if proto == 17 {
				protoName = "UDP"
			}
			t := tuple5{ipSrc: ipSrc, ipDst: ipDst, sport: sport, dport: dport, proto: protoName}
			key = flowKey(t)
			direction = r.getDirection(key, t, flags, ts)
		}

		// 改写 + VLAN 打标 + 发送
		out := pkt
		if !r.noTupleMod() && (key.a.ipSrc != "" || direction == "uplink") {
			if key.a.ipSrc != "" {
				modSrc, modDst, modSport, modDport := r.forceIpSrc, r.forceIpDst, r.forceSport, r.forceDport
				if direction == "downlink" {
					modSrc, modDst = r.forceIpDst, r.forceIpSrc
					modSport, modDport = r.forceDport, r.forceSport
				}
				// 非首片不传端口参数，双保险不碰载荷
				if isNonFirstFragment(ver, payload) {
					modSport, modDport = nil, nil
				}
				out = buildModifiedPacket(pkt, modSrc, modDst, modSport, modDport)
				if out == nil {
					out = pkt
				}
			}
		}
		iface := r.upIface
		var vlan *uint16
		if direction == "uplink" {
			vlan = r.upVlan
		} else {
			iface = r.downIface
			vlan = r.downVlan
		}
		if vlan != nil {
			out = addOrModifyVLAN(out, vlan)
		} else {
			// 未强制指定 uplink/downlink VLAN 时，保留输入帧自带的 802.1Q VLAN 标签（若有）。
			out = preserveInputVLAN(pkt, out)
		}
		sendErr := replaySendFn(iface, out)
		packets++
		if sendErr != nil {
			log.Printf("[ERROR] 发送数据包失败: %v", sendErr)
			continue
		}
		bytesInc := origLen
		if bytesInc < 60 {
			bytesInc = 60
		}
		if direction == "uplink" {
			r.upPackets++
			r.upBytes += bytesInc
		} else {
			r.downPackets++
			r.downBytes += bytesInc
		}
		r.totalBytes += bytesInc

		if deadlineExpiredAt(r.deadline) {
			r.replayTimedOut = true
			return packets, r.totalBytes, nil
		}

		// 按字节配额的全局限速：发送时刻不早于理论字节到达时刻（精确到微秒）
		if r.mbps > 0 {
			shouldElapsedSec := float64(r.totalBytes) * 8 / perPktBits
			target := pacerStart.Add(time.Duration(shouldElapsedSec * float64(time.Second)))
			preciseWaitUntil(target)
		}
	}
	return packets, r.totalBytes, nil
}

func isNonFirstFragment(ver int, ipPayload []byte) bool {
	if len(ipPayload) < 20 {
		return false
	}
	if ver == 4 {
		return binary.BigEndian.Uint16(ipPayload[6:8])&0x1FFF != 0
	}
	if ver == 6 {
		off, _, ok := ipv6FragmentOffset(ipPayload)
		return ok && off != 0
	}
	return false
}

func nowSec() float64 { return float64(time.Now().UnixNano()) / 1e9 }

// preserveInputVLAN 把输入帧原始的一层 802.1Q VLAN 头（TPID 0x8100 + TCI）回填到无标签输出帧上。
func preserveInputVLAN(orig, out []byte) []byte {
	if len(orig) < 18 || len(out) < 14 {
		return out
	}
	if binary.BigEndian.Uint16(orig[12:14]) != 0x8100 {
		return out
	}
	if binary.BigEndian.Uint16(out[12:14]) == 0x8100 {
		return out
	}
	res := make([]byte, 0, len(out)+4)
	res = append(res, out[:12]...)
	res = append(res, orig[12:16]...)
	res = append(res, out[12:]...)
	return res
}
