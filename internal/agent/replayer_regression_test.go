package agent

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"strings"
	"net"
	"os"
	"testing"
	"time"
	"path/filepath"
)

// 1) mbps=50 限速 20 包（约 9500B）应耗时约 1.5ms 量级，绝不能因 Go time.Sleep 1ms 粒度而拉到 ~20ms。
// 改为直接验证单包级间隔：20 包在 mbps=50 下总发送耗时应在 [理论值, 理论值*3 + 3ms] 内，且远小于 15ms。
func TestFix_Mbps50AccuratePacing(t *testing.T) {
	resetReplaySender(t)
	dir := t.TempDir()
	p := filepath.Join(dir, "pace.pcap")
	// 20 个包，每个 402B（IP 380B + eth 14），总 orig_len 约 9501B
	frames := make([][]byte, 20)
	sizes := []int{86, 82, 74, 402, 74, 1474, 1474, 74, 1370, 74, 1474, 1339, 74, 167, 316, 74, 239, 486, 74, 74}
	var expectedBytes int
	for i, sz := range sizes {
		b := make([]byte, sz)
		b[0], b[1], b[12], b[13] = 0x02, 0x04, 0x08, 0x00
		b[14] = 0x45
		b[23] = 6
		binary.BigEndian.PutUint16(b[34:], uint16(10000+i))
		binary.BigEndian.PutUint16(b[36:], 443)
		frames[i] = b
		expectedBytes += sz
	}
	writeReplayPcap(t, p, int(1e6), frames...)
	start := time.Now()
	_, err := replayDT0(t, map[string]any{
		"pcaps": []string{p}, "uplink_iface": "u", "downlink_iface": "d", "mbps": 50,
	})
	if err != nil {
		t.Fatal(err)
	}
	elapsed := time.Since(start)
	wantDur := time.Duration(float64(expectedBytes*8) / 50e6 * float64(time.Second))
	
	if elapsed < wantDur/2 {
		t.Fatalf("发得太快（超发限速）：elapsed=%v < want/2=%v", elapsed, wantDur/2)
	}
	if elapsed > wantDur+4*time.Millisecond {
		t.Fatalf("限速过慢（精度失控）：elapsed=%v > want+4ms=%v", elapsed, wantDur+4*time.Millisecond)
	}
}

// 2) 带 VLAN 帧强制改 IP/端口后，完整发送管线输出帧必须是合法以太网 VLAN 帧，内层 ethertype=0x0800 且 IP/TCP 校验和有效。
func TestFix_VLANForceRewriteProducesValidTaggedFrame(t *testing.T) {
	resetReplaySender(t)
	dir := t.TempDir()
	p := filepath.Join(dir, "vlan.pcap")
	raw := ipv4("10.6.1.1", "20.6.1.1", 6, tcpSeg(1111, 80, 0x02, []byte("hello")))
	tag := mkVLAN(raw, 100)
	writeReplayPcap(t, p, int(1e6), tag)
	_, err := replayDT0(t, map[string]any{
		"pcaps": []string{p}, "uplink_iface": "u", "downlink_iface": "d",
		"force_ip_src": "198.18.40.9", "force_sport": 9999,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(replaySender.sent) != 1 {
		t.Fatalf("want 1 packet, got %d", len(replaySender.sent))
	}
	out := replaySender.sent[0]
	if binary.BigEndian.Uint16(out[12:14]) != 0x8100 {
		t.Fatalf("expected outer 802.1Q tag, got % x", out[12:14])
	}
	if got := binary.BigEndian.Uint16(out[14:16]); got != 100 {
		t.Fatalf("expected preserved VLAN 100 (when uplink_vlan=nil), got %d", got)
	}
	if got := binary.BigEndian.Uint16(out[16:18]); got != 0x0800 {
		t.Fatalf("inner ethertype want 0x0800 got 0x%04x (malformed VLAN frame)", got)
	}
	ip := out[18:]
	if ip[0]>>4 != 4 {
		t.Fatalf("IP header not at offset 18: % x", out[18:22])
	}
	if ip[12] != 198 {
		t.Fatalf("src IP not rewritten: %v", net.IP(ip[12:16]))
	}
	if ipChecksum(ip[:20]) != 0 {
		t.Fatalf("IP checksum invalid")
	}
	if tcpChecksum(ip[:20], ip[20:]) != 0 {
		t.Fatalf("TCP checksum invalid")
	}
}

// 3) IP 分片的非首片：只改 IP 地址与 IP 校验和，绝不得碰载荷数据区、不算传输层校验和。
func TestFix_NonFirstFragmentPayloadUntouched(t *testing.T) {
	resetReplaySender(t)
	dir := t.TempDir()
	p := filepath.Join(dir, "frag.pcap")
	data := bytes.Repeat([]byte{0xAA}, 40)
	ip := make([]byte, 20+len(data))
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:], uint16(len(ip)))
	binary.BigEndian.PutUint16(ip[6:], 185) // offset=185 (>0), MF=0
	ip[8] = 64
	ip[9] = 6 // 原上层是 TCP，但这是非首片
	copy(ip[12:16], net.ParseIP("198.18.140.1").To4())
	copy(ip[16:20], net.ParseIP("198.18.141.1").To4())
	ethFrame := ethFrame(0x0800, ip)
	copy(ethFrame[34:], data)
	writeReplayPcap(t, p, int(1e6), ethFrame)
	_, err := replayDT0(t, map[string]any{
		"pcaps": []string{p}, "uplink_iface": "u", "downlink_iface": "d",
		"force_ip_src": "198.18.99.9", "force_sport": 0x1234,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(replaySender.sent) != 1 {
		t.Fatalf("want 1 packet, got %d", len(replaySender.sent))
	}
	out := replaySender.sent[0]
	ipHdr := out[14:34]
	if ipChecksum(ipHdr) != 0 {
		t.Fatalf("IP header checksum invalid")
	}
	if !bytes.Equal(ipHdr[12:16], net.ParseIP("198.18.99.9").To4()) {
		t.Fatalf("fragment src IP not rewritten")
	}
	if !bytes.Equal(out[34:], data) {
		t.Fatalf("non-first fragment payload corrupted: % x (want all 0xAA)", out[34:])
	}
}

// 4) IPv6 带 Hop-by-Hop 扩展头：改端口应改在真正的 TCP 头偏移处，伪头 next header 应为 6 且长度不含扩展头。
func TestFix_IPv6ExtensionHeaderPortRewrite(t *testing.T) {
	resetReplaySender(t)
	dir := t.TempDir()
	p := filepath.Join(dir, "v6hbh.pcap")
	// 40B IPv6 (nh=0 Hop-by-Hop) + 8B HBH (next=6, hdrlen=0) + 24B TCP
	pkt := make([]byte, 14+40+8+24)
	pkt[12], pkt[13] = 0x86, 0xDD
	ip6 := pkt[14:54]
	ip6[0] = 0x60
	binary.BigEndian.PutUint16(ip6[4:], uint16(8+24))
	ip6[6] = 0 // next header = Hop-by-Hop
	copy(ip6[8:24], net.ParseIP("2001:db8::1").To16())
	copy(ip6[24:40], net.ParseIP("2001:db8::2").To16())
	hbh := pkt[54:62]
	hbh[0] = 6 // next = TCP
	tcp := pkt[62:86]
	binary.BigEndian.PutUint16(tcp[0:], 54321)
	binary.BigEndian.PutUint16(tcp[2:], 443)
	tcp[12] = 0x50
	tcp[13] = 0x02
	pseudo := append(append([]byte{}, ip6[8:40]...), 0, 0, 0, 6) // proto next header = 6
	_ = pseudo
	pseudoHdr := make([]byte, 0, 36+len(tcp))
	pseudoHdr = append(pseudoHdr, ip6[8:40]...)
	pseudoHdr = append(pseudoHdr, byte(len(tcp)>>24), byte(len(tcp)>>16), byte(len(tcp)>>8), byte(len(tcp)))
	pseudoHdr = append(pseudoHdr, 0, 0, 0, 6)
	binary.BigEndian.PutUint16(tcp[16:], checksumBytes(append(append([]byte{}, pseudoHdr...), tcp...)))
	copy(pkt[86:], []byte{})
	writeReplayPcap(t, p, int(1e6), pkt)
	_, err := replayDT0(t, map[string]any{
		"pcaps": []string{p}, "uplink_iface": "u", "downlink_iface": "d",
		"force_sport": 12345,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(replaySender.sent) != 1 {
		t.Fatalf("want 1 packet")
	}
	out := replaySender.sent[0]
	gotSport := binary.BigEndian.Uint16(out[62:64])
	if gotSport != 12345 {
		t.Fatalf("sport at real TCP offset want 12345, got %d", gotSport)
	}
	// 验证 TCP checksum（伪头 proto=6，length 为 TCP 段长度）
	tseg := out[62:]
	ph := append(append([]byte{}, out[22:38]...), out[38:54]...)
	ph = append(ph, byte(len(tseg)>>24), byte(len(tseg)>>16), byte(len(tseg)>>8), byte(len(tseg)))
	ph = append(ph, 0, 0, 0, 6)
	if checksumBytes(append(ph, tseg...)) != 0 {
		t.Fatalf("TCP checksum after HBH rewrite invalid")
	}
}

// 辅助：避免未使用 import 告警
var _ = os.WriteFile
var _ = json.Marshal
var _ = time.Now

func writeBE_Pcap(path string, frames ...[]byte) error {
	var buf []byte
	g := make([]byte, 24)
	binary.BigEndian.PutUint32(g, 0xA1B2C3D4) // big-endian magic bytes: a1 b2 c3 d4
	binary.BigEndian.PutUint16(g[4:], 2)
	binary.BigEndian.PutUint16(g[6:], 4)
	binary.BigEndian.PutUint32(g[16:], 65535)
	binary.BigEndian.PutUint32(g[20:], 1)
	buf = append(buf, g...)
	for _, f := range frames {
		h := make([]byte, 16)
		binary.BigEndian.PutUint32(h[0:], 1700000000)
		binary.BigEndian.PutUint32(h[4:], 123456)
		binary.BigEndian.PutUint32(h[8:], uint32(len(f)))
		binary.BigEndian.PutUint32(h[12:], uint32(len(f)))
		buf = append(buf, h...)
		buf = append(buf, f...)
	}
	return os.WriteFile(path, buf, 0o644)
}

// 5) 大端字节序 pcap（tcpdump 在部分平台输出）必须正确解析发送，不能 total_packets=0 静默成功。
func TestFix_BigEndianPcap(t *testing.T) {
	resetReplaySender(t)
	dir := t.TempDir()
	p := filepath.Join(dir, "be.pcap")
	f1 := ipv4("10.31.0.1", "10.31.0.2", 17, udpSeg(5001, 53))
	f2 := ipv4("10.31.0.2", "10.31.0.1", 17, udpSeg(53, 5001))
	writeBE_Pcap(p, f1, f2)
	m, err := replayDT0(t, map[string]any{
		"pcaps": []string{p}, "uplink_iface": "u", "downlink_iface": "d",
	})
	if err != nil {
		t.Fatal(err)
	}
	if m["total_packets"] != float64(2) || len(replaySender.sent) != 2 {
		t.Fatalf("big-endian pcap want 2 packets sent, got %v (sent=%d)", m, len(replaySender.sent))
	}
}

// 6) 截断的 pcap 记录不得静默当成正常结束返回成功，必须报错告知文件损坏（防止少发报文误判）。
func TestFix_TruncatedPcapReturnsError(t *testing.T) {
	resetReplaySender(t)
	dir := t.TempDir()
	p := filepath.Join(dir, "trunc.pcap")
	writeReplayPcap(t, p, int(1e6), ipv4("10.32.0.1", "10.32.0.2", 17, udpSeg(1, 2)))
	f, _ := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0o644)
	hdr := make([]byte, 16)
	binary.LittleEndian.PutUint32(hdr[8:], 100) // 声明 100B，只给 10B
	f.Write(hdr)
	f.Write(make([]byte, 10))
	f.Close()

	m, err := replayDT0(t, map[string]any{
		"pcaps": []string{p}, "uplink_iface": "u", "downlink_iface": "d",
	})
	if err != nil {
		t.Fatal(err)
	}
	if m["status"] != "error" {
		t.Fatalf("truncated pcap must return status=error, got %v", m)
	}
}

// 7) 批量发送：第 2 个文件不存在时，必须在第 1 个包发出前预检失败（避免非原子半批次流量进网干扰 DPI 会话）。
func TestFix_BatchPreflightBeforeAnyPacket(t *testing.T) {
	resetReplaySender(t)
	dir := t.TempDir()
	p1 := filepath.Join(dir, "ok.pcap")
	writeReplayPcap(t, p1, int(1e6), ipv4("10.33.0.1", "10.33.0.2", 17, udpSeg(1, 2)))
	p2 := filepath.Join(dir, "missing.pcap")

	m, err := replayDT0(t, map[string]any{
		"pcaps": []string{p1, p2}, "uplink_iface": "u", "downlink_iface": "d",
	})
	if err != nil {
		t.Fatal(err)
	}
	if m["status"] != "error" {
		t.Fatalf("want error, got %v", m)
	}
	if n := len(replaySender.sent); n != 0 {
		t.Fatalf("preflight failed but %d packets were already sent onto wire", n)
	}
	// 保持原有错误文案包含“pcap不存在”，兼容上层脚本匹配
	msg, _ := m["message"].(string)
	if !strings.Contains(msg, "pcap不存在") {
		t.Fatalf("want message contains pcap不存在, got %s", msg)
	}
}

// 8) 单接口（uplink_iface == downlink_iface）带 force 端口改写时，回程包也要被识别为 downlink，
// 对称改写到 (force_dst, force_dport) -> (force_src, force_sport)，不能把回程源端口改成客户端新端口。
func TestFix_SingleIfaceForceSymmetricRewrite(t *testing.T) {
	resetReplaySender(t)
	dir := t.TempDir()
	p := filepath.Join(dir, "sym.pcap")
	syn := ipv4("10.50.0.1", "10.50.0.2", 6, tcpSeg(1234, 80, 0x02, nil))
	synack := ipv4("10.50.0.2", "10.50.0.1", 6, tcpSeg(80, 1234, 0x12, nil))
	writeReplayPcap(t, p, int(1e6), syn, synack)
	_, err := replayDT0(t, map[string]any{
		"pcaps": []string{p}, "uplink_iface": "eth0", "downlink_iface": "eth0",
		"force_ip_src": "192.168.1.10", "force_ip_dst": "192.168.2.20",
		"force_sport": 50000, "force_dport": 9000,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(replaySender.sent) != 2 {
		t.Fatalf("want 2 sent, got %d", len(replaySender.sent))
	}
	p0 := replaySender.sent[0][14:]
	p1 := replaySender.sent[1][14:]
	if got := netIP(p0[12:16]); got != "192.168.1.10" {
		t.Fatalf("uplink src want 192.168.1.10 got %s", got)
	}
	if got := netIP(p1[12:16]); got != "192.168.2.20" {
		t.Fatalf("downlink src (symmetric swap) want 192.168.2.20 got %s (src=%s sport=%d)", got, netIP(p1[12:16]), binary.BigEndian.Uint16(p1[20:22]))
	}
	if got := binary.BigEndian.Uint16(p1[20:22]); got != 9000 {
		t.Fatalf("downlink sport (symmetric swap) want 9000 got %d", got)
	}
}

func netIP(b []byte) string {
	return net.IP(b).String()
}

var _ = json.Marshal

// 9) 回程包 MAC 不对称（经过路由/网关）时，方向判定按 IP/端口五元组识别，不因 MAC 不同而误判为上行。
func TestFix_DirectionIgnoresMACAsymmetry(t *testing.T) {
	resetReplaySender(t)
	dir := t.TempDir()
	p := filepath.Join(dir, "mac.pcap")
	syn := ipv4("10.50.0.1", "10.50.0.2", 6, tcpSeg(1234, 80, 0x02, nil)) // client MAC -> gw MAC
	synack := ipv4("10.50.0.2", "10.50.0.1", 6, tcpSeg(80, 1234, 0x12, nil)) // 网关回程 MAC 未必等于对称互换
	synack[0], synack[1], synack[2] = 0xaa, 0xbb, 0xcc // 非对称回程 MAC
	synack[6], synack[7], synack[8] = 0x11, 0x22, 0x33
	writeReplayPcap(t, p, int(1e6), syn, synack)
	_, err := replayDT0(t, map[string]any{
		"pcaps": []string{p}, "uplink_iface": "eth0", "downlink_iface": "eth0",
		"force_ip_src": "192.168.1.10", "force_ip_dst": "192.168.2.20",
		"force_sport": 50000, "force_dport": 9000,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(replaySender.sent) != 2 {
		t.Fatalf("want 2 sent")
	}
	p1 := replaySender.sent[1][14:]
	if got := netIP(p1[12:16]); got != "192.168.2.20" {
		t.Fatalf("asymmetric-MAC reply must be downlink (src=192.168.2.20), got src=%s sport=%d", got, binary.BigEndian.Uint16(p1[20:22]))
	}
}

func TestFix_PcapCacheUnsupportedExplicitError(t *testing.T) {
	resetReplaySender(t)
	dir := t.TempDir()
	p := filepath.Join(dir, "c.pcap")
	writeReplayPcap(t, p, int(1e6), ipv4("10.90.0.1", "10.90.0.2", 17, udpSeg(1, 2)))
	m, err := replayDT0(t, map[string]any{
		"pcaps": []string{p}, "uplink_iface": "u", "downlink_iface": "d",
		"enable_pcap_cache": true, "pcap_cache_dir": dir,
	})
	if err != nil {
		t.Fatal(err)
	}
	if m["status"] != "error" {
		t.Fatalf("enable_pcap_cache=true must return explicit error, got %v", m)
	}
	if len(replaySender.sent) != 0 {
		t.Fatalf("must not send packets when cache unsupported")
	}
}
