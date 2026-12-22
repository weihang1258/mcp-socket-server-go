package mcpbridge

import "testing"

// probeInner：封堵保持 3 秒下限（纯 HTTP），重定向/弹窗抬到 10 秒。
func TestProbeInnerFloor(t *testing.T) {
	cases := []struct {
		to   int
		mode string
		want int
	}{
		{60, "封堵", 50},  // 默认：to-10 已高于下限
		{10, "封堵", 3},   // 封堵下限 3
		{20, "封堵", 10},  // to-10=10 高于 3
		{60, "重定向", 50},
		{10, "重定向", 10}, // 浏览器下限 10
		{19, "重定向", 10}, // to-10=9 < 10 → 抬到 10
		{20, "重定向", 10},
		{25, "重定向", 15},
		{60, "弹窗", 50},
		{11, "弹窗", 10},
	}
	for _, c := range cases {
		if got := probeInner(c.to, c.mode); got != c.want {
			t.Errorf("probeInner(%d, %q) = %d, want %d", c.to, c.mode, got, c.want)
		}
	}
}
