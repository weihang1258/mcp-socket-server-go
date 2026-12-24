package agent

import (
	"io"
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
	macSrc, macDst string
	ipSrc, ipDst   string
	sport, dport   uint16
	proto          string // TCP/UDP/OTHER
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

// reversedKey 反向五元组。
func reversedKey(k tuple5Key, t tuple5) tuple5Key {
	rev := t
	rev.macSrc, rev.macDst = t.macDst, t.macSrc
	rev.ipSrc, rev.ipDst = t.ipDst, t.ipSrc
	rev.sport, rev.dport = t.dport, t.sport
	return tuple5Key{a: rev, b: mirror(rev), proto: k.proto}
}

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
		return 6, ipv6String(payload[8:24]), ipv6String(payload[24:40]), payload[6], payload[40:]
	}
	return 0, "", "", 0, nil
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

// buildModifiedPacket 五元组改写（IPv4↔IPv4 完整；v4↔v6 互转含 ICMP 半成品照抄）。
// 返回 nil = 原样（无法处理）。
//
// 带 VLAN 标签的帧先剥标签再解析 IP（对齐 Python modify_packet replayer.py:585-589
// 先 parse_vlan 再取 payload——漏剥会让 force_ip_* 对 VLAN 包静默失效，评审 N11）。
// 整段 panic 兜底转 nil（对齐 Python except Exception → return eth_bytes，评审 N20）。
func buildModifiedPacket(ethBytes []byte, modSrc, modDst *string, modSport, modDport *uint16) (out []byte) {
	defer func() {
		if r := recover(); r != nil {
			out = nil // 畸形帧原样回放，不让单包 panic 断整条回放
		}
	}()
	if len(ethBytes) < 14 {
		return nil
	}
	payload := ethBytes[14:]
	if binary.BigEndian.Uint16(ethBytes[12:14]) == 0x8100 {
		_, _, rest, ok := parseVLANID(payload)
		if !ok || len(rest) < 1 {
			return nil
		}
		payload = rest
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

	// 仅端口改写（modSrc/modDst 为 nil）也走本分支：Python 的 modified_ip_src/dst
	// 默认取原始五元组（恒非 None），target_is_ipv4 按包实际版本成立，端口与 IP
	// 共用一段改写逻辑。此前只看地址导致仅端口时整包被跳过（N11 伴随缺陷）。
	if ver == 4 && (srcIs4 || dstIs4 || modSport != nil || modDport != nil) {
		ihl := int(payload[0]&0x0F) * 4
		ipHdr := append([]byte{}, payload[:ihl]...)
		trans := append([]byte{}, payload[ihl:]...)
		proto := ipHdr[9]
		if modSrc != nil {
			copy(ipHdr[12:16], net.ParseIP(*modSrc).To4())
		}
		if modDst != nil {
			copy(ipHdr[16:20], net.ParseIP(*modDst).To4())
		}
		if proto == 6 || proto == 17 || proto == 132 {
			if !rewritePorts(trans, modSport, modDport) {
				return nil // Python IndexError → 整包原样
			}
		}
		if proto == 6 || proto == 17 {
			// 校验和重算（TCP offset16、UDP offset6；SCTP 不动）
			off := 16
			if proto == 17 {
				off = 6
			}
			if off+2 <= len(trans) {
				trans[off] = 0
				trans[off+1] = 0
				binary.BigEndian.PutUint16(trans[off:], tcpChecksum(ipHdr, trans))
			}
		} else if proto == 1 && len(trans) >= 4 {
			trans[2], trans[3] = 0, 0
			binary.BigEndian.PutUint16(trans[2:], checksumBytes(trans))
		}
		ipHdr[10], ipHdr[11] = 0, 0
		binary.BigEndian.PutUint16(ipHdr[10:], checksumBytes(ipHdr))
		return append(append([]byte{}, ethBytes[:14]...), append(ipHdr, trans...)...)
	}
	if ver == 6 && (srcIs4 || dstIs4) { // v6→v4（Python 467-515 半成品照抄）
		if len(payload) < 40 {
			return nil
		}
		nh := payload[6]
		if nh != 6 && nh != 17 && nh != 132 && nh != 58 {
			return nil
		}
		trans := append([]byte{}, payload[40:]...)
		var sport, dport uint16
		if nh == 6 || nh == 17 || nh == 132 {
			if len(trans) >= 4 {
				sport = binary.BigEndian.Uint16(trans)
				dport = binary.BigEndian.Uint16(trans[2:])
			}
			if modSport != nil {
				sport = *modSport
			}
			if modDport != nil {
				dport = *modDport
			}
		}
		v4 := make([]byte, 20)
		v4[0] = 0x45
		binary.BigEndian.PutUint16(v4[2:], uint16(20+len(trans)))
		v4[8] = 64
		v4[9] = nh // ICMPv6 载荷直搬（半成品照抄：protocol 写 58）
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
			if len(trans) < 4 {
				// 有意偏离：Python bytearray 切片赋值会自动扩展，短段也能"成功"，
				// 但产出的是补零后的畸形段（端口写进去、后续校验和按扩展长度算）。
				// 回放原包比发畸形包安全，可观察差异仅在畸形 pcap 上。
				return nil
			}
			binary.BigEndian.PutUint16(trans, sport)
			binary.BigEndian.PutUint16(trans[2:], dport)
			off := 16
			if nh == 17 {
				off = 6
			}
			if off+2 <= len(trans) {
				trans[off], trans[off+1] = 0, 0
				binary.BigEndian.PutUint16(trans[off:], tcpChecksum(v4, trans))
			}
		}
		v4[10], v4[11] = 0, 0
		binary.BigEndian.PutUint16(v4[10:], checksumBytes(v4))
		return append(append([]byte{}, ethBytes[:14]...), append(v4, trans...)...)
	}
	if ver == 4 && (srcIs6 || dstIs6) { // v4→v6（Python 517-562 半成品照抄）
		if len(payload) < 20 {
			return nil
		}
		proto := payload[9]
		if proto != 6 && proto != 17 && proto != 132 && proto != 1 {
			return nil
		}
		trans := append([]byte{}, payload[20:]...)
		var sport, dport uint16
		if proto == 6 || proto == 17 || proto == 132 {
			if len(trans) >= 4 {
				sport = binary.BigEndian.Uint16(trans)
				dport = binary.BigEndian.Uint16(trans[2:])
			}
			if modSport != nil {
				sport = *modSport
			}
			if modDport != nil {
				dport = *modDport
			}
		}
		v6 := make([]byte, 40)
		v6[0] = 0x60
		binary.BigEndian.PutUint16(v6[4:], uint16(len(trans)))
		v6[6] = proto // ICMP 转 ICMPv6：next header 写 1（半成品照抄）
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
			if len(trans) < 4 {
				return nil // 同 v6→v4：短段不产出畸形包，原样回放
			}
			binary.BigEndian.PutUint16(trans, sport)
			binary.BigEndian.PutUint16(trans[2:], dport)
			off := 16
			if proto == 17 {
				off = 6
			}
			if off+2 <= len(trans) {
				trans[off], trans[off+1] = 0, 0
				binary.BigEndian.PutUint16(trans[off:], tcpChecksum(v6, trans))
			}
		}
		return append(append([]byte{}, ethBytes[:14]...), append(v6, trans...)...)
	}
	if ver == 6 && (srcIs6 || dstIs6 || modSport != nil || modDport != nil) {
		ipHdr := append([]byte{}, payload[:40]...)
		trans := append([]byte{}, payload[40:]...)
		nh := ipHdr[6]
		if modSrc != nil {
			copy(ipHdr[8:24], net.ParseIP(*modSrc).To16())
		}
		if modDst != nil {
			copy(ipHdr[24:40], net.ParseIP(*modDst).To16())
		}
		if nh == 6 || nh == 17 || nh == 132 {
			if !rewritePorts(trans, modSport, modDport) {
				return nil
			}
			off := 16
			if nh == 17 {
				off = 6
			}
			if off+2 <= len(trans) {
				trans[off], trans[off+1] = 0, 0
				binary.BigEndian.PutUint16(trans[off:], tcpChecksum(ipHdr, trans))
			}
		} else if nh == 58 && len(trans) >= 4 {
			trans[2], trans[3] = 0, 0
			binary.BigEndian.PutUint16(trans[2:], checksumBytes(trans))
		}
		return append(append([]byte{}, ethBytes[:14]...), append(ipHdr, trans...)...)
	}
	return nil // v4↔v6 互转需对侧地址族全指定；未满足场景原样（半成品分支少用，照抄语义从简）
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
	if vlan == nil {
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
	if err := replayPrepareFn(req.UpIface, req.DownIface); err != nil {
		return dt0Error(err), nil // 对应 Python _setup_sockets() 异常 → except → error JSON
	}
	r.startTime = nowSec()
	var totalBytesSent int
	for _, f := range req.Pcaps {
		if deadlineExpiredAt(r.deadline) {
			return dt0Timeout(statsSoFar(r)), nil
		}
		pkts, _, ferr := r.replayFile(f)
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
		totalBytesSent = r.totalBytes
		// 全局限速（对齐 replay_files：按累计字节的期望耗时补睡）
		if r.mbps > 0 {
			elapsed := nowSec() - r.startTime
			should := float64(totalBytesSent) * 8 / float64(r.mbps) / 1e6
			if should > elapsed {
				time.Sleep(time.Duration((should - elapsed) * float64(time.Second)))
			}
		}
	}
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

// replayFile 单文件回放，返回 (packets, 累计字节, err)。
// err 非空 = Python RuntimeError（文件缺失/全局头不完整）→ dt0 error JSON。
func (r *replayer) replayFile(path string) (int, int, error) {
	if _, err := os.Stat(path); err != nil {
		return 0, r.totalBytes, fmt.Errorf("pcap不存在：%s", path)
	}
	// 流式逐记录读（评审 B11）：os.ReadFile 整文件常驻（1GB pcap = 1GB 内存）。
	// pcap 结构简单（24B 全局头 + [16B 记录头][data]*），单包缓冲即可。
	f, err := os.Open(path)
	if err != nil {
		return 0, r.totalBytes, fmt.Errorf("pcap不存在：%s", path)
	}
	defer f.Close()
	g := make([]byte, 24)
	if _, err := io.ReadFull(f, g); err != nil {
		return 0, r.totalBytes, fmt.Errorf("pcap 全局头不完整：%s", path)
	}
	magic := binary.LittleEndian.Uint32(g[:4])
	divisor := float64(1e6)
	if magic == 0xA1B23C4D || magic == 0x4D3CB2A1 {
		divisor = 1e9
	}
	packets := 0
	lastSend := time.Now()
	perPktBits := float64(r.mbps) * 1e6
	hdr := make([]byte, 16)
	for {
		if _, err := io.ReadFull(f, hdr); err != nil {
			break // 记录头不完整 → 文件结束/截断
		}
		sec := binary.LittleEndian.Uint32(hdr)
		frac := binary.LittleEndian.Uint32(hdr[4:])
		incl := int(binary.LittleEndian.Uint32(hdr[8:]))
		origLen := int(binary.LittleEndian.Uint32(hdr[12:]))
		if incl <= 0 || incl > 1<<24 { // 16MB 单包上限（pcap 规范上限 65535，取宽裕值防坏帧巨分配）
			break
		}
		pkt := make([]byte, incl)
		if _, err := io.ReadFull(f, pkt); err != nil {
			break // 记录体截断
		}
		ts := float64(sec) + float64(frac)/divisor

		// 解析：eth → VLAN → IP；非 IP 跳过（不计数）
		if len(pkt) < 14 {
			continue
		}
		ethType := binary.BigEndian.Uint16(pkt[12:14])
		payload := pkt[14:]
		if ethType == 0x8100 {
			_, et, rest, ok := parseVLANID(payload)
			if !ok {
				continue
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
		if r.directionless() && r.noTupleMod() && !r.forceBuildFlow {
			direction = "uplink"
			key = tuple5Key{}
		} else {
			macSrc := fmt.Sprintf("%x", pkt[6:12])
			macDst := fmt.Sprintf("%x", pkt[0:6])
			sport, dport, flags := transportParse(proto, trans)
			protoName := "OTHER"
			if proto == 6 {
				protoName = "TCP"
			} else if proto == 17 {
				protoName = "UDP"
			}
			t := tuple5{macSrc: macSrc, macDst: macDst, ipSrc: ipSrc, ipDst: ipDst, sport: sport, dport: dport, proto: protoName}
			key = tuple5Key{a: t, b: mirror(t), proto: protoName}
			direction = r.getDirection(key, t, flags, ts)
		}

		// 改写（对称换向，modify_packet 语义）+ VLAN + 发送
		out := pkt
		if !r.noTupleMod() && key.a.ipSrc != "" {
			modSrc, modDst, modSport, modDport := r.forceIpSrc, r.forceIpDst, r.forceSport, r.forceDport
			if direction == "downlink" {
				// 下行：源用 force_dst、目的用 force_src（端口同理）
				modSrc, modDst = r.forceIpDst, r.forceIpSrc
				modSport, modDport = r.forceDport, r.forceSport
			}
			out = buildModifiedPacket(pkt, modSrc, modDst, modSport, modDport)
			if out == nil {
				out = pkt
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
		out = addOrModifyVLAN(out, vlan)
		sendErr := replaySendFn(iface, out)
		packets++ // Python packets_count += 1 无条件（发送失败仅跳过字节统计）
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

		// 到点真停：包循环中途也要立刻停，而不是等整个 pcap 发完（方案 §6.2）
		if deadlineExpiredAt(r.deadline) {
			r.replayTimedOut = true
			return packets, r.totalBytes, nil
		}

		// 每包限速（对齐 replay_file：delay=incl*8/bps）
		if r.mbps > 0 {
			delay := float64(incl) * 8 / perPktBits
			elapsed := time.Since(lastSend).Seconds()
			if delay > elapsed {
				time.Sleep(time.Duration((delay - elapsed) * float64(time.Second)))
			}
			lastSend = time.Now()
		}
	}
	return packets, r.totalBytes, nil
}

func nowSec() float64 { return float64(time.Now().UnixNano()) / 1e9 }
