package agent

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

// 回归：--disable-gpu + --disable-software-rasterizer + --single-process 在
// chromium 71 上渲染真实页面时必崩（真机 183 实测三参数同在 0/3、去任一 3/3）。
// software-rasterizer 已从 pythonChromeArgs 摘除；这条守住它不被"对齐 Python"搬回来。
func TestChromeArgsNoRasterizerCombo(t *testing.T) {
	for _, a := range pythonChromeArgs {
		if a == "--disable-software-rasterizer" {
			t.Fatalf("--disable-software-rasterizer 不得与 --disable-gpu/--single-process 同用（chromium 71 渲染阶段 _exit(1)）")
		}
	}
	if len(pythonChromeArgs) != 10 {
		t.Fatalf("参数数应为 10（boce.py 11 项去掉 software-rasterizer），实际 %d", len(pythonChromeArgs))
	}
}

// 真机验收（设计 §9.4）：chromedp 驱动真实 chromium 走重定向链。
// 需要 /opt/socket/chrome-linux/chrome（或 SOCKETSTACK_TEST_CHROMIUM）。
func TestRealBoceRedirectE2E(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("需要 root（真机验收，sudo 运行）")
	}
	chromium := effectiveChromium("")
	if !chromiumUsable(chromium) {
		t.Skip("chromium 不存在: " + chromium)
	}
	// 冒烟先验证 chromium 能起（老版本可能缺依赖）
	if code, _, stderr := execChromiumSmoke(chromium); code != 0 {
		t.Skipf("chromium 冒烟失败(缺依赖库?): %s", stderr)
	}

	// 重定向链: /start → 302 /mid → 302 /final
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/start", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/mid", http.StatusFound)
	})
	mux.HandleFunc("/mid", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/final", http.StatusFound)
	})
	mux.HandleFunc("/final", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<html><body>final</body></html>"))
	})
	srv = httptest.NewServer(mux)
	defer srv.Close()

	// dt131 全链路（重定向模式）：预检(chromium 存在+dump-dom 自检)→chromedp 判定
	payload, _ := json.Marshal(map[string]any{
		"url": srv.URL + "/start", "count": 1, "timeout": 30, "mode": "重定向",
	})
	resp, err := runDT(t, 131, payload)
	if err != nil {
		t.Fatalf("runtime error must not escape (Python 冒泡语义): %v", err)
	}
	var m map[string]any
	json.Unmarshal(unwrapDT131(t, resp), &m)
	t.Logf("重定向拨测结果: %v", m)
	if m["success"] != float64(1) {
		t.Fatalf("redirect should succeed: %v", m)
	}
}

func execChromiumSmoke(path string) (int, string, string) {
	return execCmdArgs(path, "--headless", "--no-sandbox", "--disable-gpu", "--dump-dom", "about:blank")
}

// 真机：无跳转且仅 1 次 request → 重定向判定失败（Python 同语义）
func TestRealBoceNoRedirectFails(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("需要 root（真机验收，sudo 运行）")
	}
	chromium := effectiveChromium("")
	if !chromiumUsable(chromium) {
		t.Skip("chromium 不存在: " + chromium)
	}
	if code, _, stderr := execChromiumSmoke(chromium); code != 0 {
		t.Skipf("chromium 冒烟失败: %s", stderr)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<html><body>plain</body></html>"))
	}))
	defer srv.Close()

	// URL 必须带结尾斜杠：chromium 会把 http://host 规范化为 http://host/，
	// frame.url != initial_url 恒成立 → Python 同样误判为跳转成功（见下一个测试）
	payload, _ := json.Marshal(map[string]any{
		"url": srv.URL + "/", "count": 1, "timeout": 30, "mode": "重定向",
	})
	resp, err := runDT(t, 131, payload)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	json.Unmarshal(unwrapDT131(t, resp), &m)
	if m["success"] != float64(0) || m["fail"] != float64(1) {
		t.Fatalf("no-redirect must fail: %v", m)
	}
}

// 真机：URL 规范化即"跳转"——Python `frame.url != initial_url` 的原样复刻。
// 不带斜杠的 URL 被 chromium 规范化后与 initial 不等，无重定向也判成功。
func TestRealBoceURLNormalizationCountsAsJump(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("需要 root（真机验收，sudo 运行）")
	}
	chromium := effectiveChromium("")
	if !chromiumUsable(chromium) {
		t.Skip("chromium 不存在")
	}
	if code, _, stderr := execChromiumSmoke(chromium); code != 0 {
		t.Skipf("chromium 冒烟失败: %s", stderr)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<html><body>plain</body></html>"))
	}))
	defer srv.Close()

	payload, _ := json.Marshal(map[string]any{
		"url": srv.URL, "count": 1, "timeout": 30, "mode": "重定向",
	})
	resp, err := runDT(t, 131, payload)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	json.Unmarshal(unwrapDT131(t, resp), &m)
	if m["success"] != float64(1) {
		t.Fatalf("bare-host URL 规范化后必须按 Python 语义判成功: %v", m)
	}
}

// 弹窗/未知模式恒失败（Python 未实现）
func TestRealBoceUnimplementedModeFails(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("需要 root")
	}
	chromium := effectiveChromium("")
	if !chromiumUsable(chromium) {
		t.Skip("chromium 不存在")
	}
	if code, _, _ := execChromiumSmoke(chromium); code != 0 {
		t.Skip("chromium 冒烟失败")
	}
	payload, _ := json.Marshal(map[string]any{
		"url": "http://127.0.0.1:1", "count": 2, "timeout": 10, "mode": "弹窗",
	})
	resp, _ := runDT(t, 131, payload)
	var m map[string]any
	json.Unmarshal(unwrapDT131(t, resp), &m)
	if m["total"] != float64(2) || m["fail"] != float64(2) || m["success"] != float64(0) {
		t.Fatalf("弹窗 must all fail with total=count: %v", m)
	}
}

// count > 1 必须并行（Python asyncio.gather）：串行会让耗时 ≈ count×单次，
// 撞穿 MCP 桥的 timeout+10。这里用注入的 100ms 单次任务验证总耗时远小于串行和。
func TestBoceBrowserCountIsParallel(t *testing.T) {
	prev := boceRunOnceFn
	t.Cleanup(func() { boceRunOnceFn = prev })
	const count = 8
	var inFlight, maxInFlight atomic.Int32
	boceRunOnceFn = func(string, string, int, string) bool {
		n := inFlight.Add(1)
		for {
			m := maxInFlight.Load()
			if n <= m || maxInFlight.CompareAndSwap(m, n) {
				break
			}
		}
		time.Sleep(50 * time.Millisecond) // 保证并发窗口重叠
		inFlight.Add(-1)
		return true
	}
	payload, _ := json.Marshal(map[string]any{"url": "http://example.invalid/", "chromium_path": "/bin/true"})
	resp, err := boceBrowser(payload, "重定向", count, 30)
	if err != nil {
		t.Fatal(err)
	}
	// 直接数并发峰值，不靠墙钟阈值：CI/负载机上一台忙就会让耗时抖动，
	// 而「同时在跑几次」是串行/并行的定义本身。
	if got := maxInFlight.Load(); got < 2 {
		t.Fatalf("count=%d 应并发执行（Python asyncio.gather），实际峰值并发 %d（串行）", count, got)
	}
	var r struct {
		Total   int `json:"total"`
		Success int `json:"success"`
	}
	json.Unmarshal(resp[4:], &r)
	if r.Total != count || r.Success != count {
		t.Fatalf("统计错: %+v", r)
	}
}

// 回归：直接拨测媒体文件（.mp4/.ogg）必须判成功。
// 旧实现用 chromedp.Navigate（等 load 事件），媒体文件的 load 阶段被 chromium
// 中止 → 立刻拿到 ERR_ABORTED 并在 0 跳转 / 1 request 上判失败。原版 pyppeteer
// goto(waitUntil='domcontentloaded') 不等 load，同时 sleep(3) 里第二个 range
// 请求会到，requests>1 成立。真机 147 实测：旧 1/6、原版 5/5。
func TestRealBoceMediaURLWaitsDomContent(t *testing.T) {
	chromium := effectiveChromium("")
	if !chromiumUsable(chromium) {
		t.Skip("chromium 不存在: " + chromium)
	}
	if code, _, stderr := execChromiumSmoke(chromium); code != 0 {
		t.Skipf("chromium 冒烟失败(缺依赖库?): %s", stderr)
	}
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		b := make([]byte, 256<<10) // 够大：chromium 会触发 range 请求
		w.Header().Set("Content-Type", "video/mp4")
		w.Header().Set("Accept-Ranges", "bytes")
		w.Write(b)
	}))
	defer srv.Close()

	payload, _ := json.Marshal(map[string]any{
		"url": srv.URL + "/clip.mp4", "count": 1, "timeout": 20, "mode": "重定向",
	})
	resp, err := runDT(t, 131, payload)
	if err != nil {
		t.Fatalf("runtime error must not escape: %v", err)
	}
	var m map[string]any
	json.Unmarshal(unwrapDT131(t, resp), &m)
	if m["success"] != float64(1) {
		t.Fatalf("媒体文件 URL 必须判成功（对齐 pyppeteer domcontentloaded）: %v (服务端收到 %d 次请求)", m, hits.Load())
	}
	// 耗时断言区分实现：旧实现等 load，媒体文件被中止即 ERR_ABORTED 返回（~0.1s），
	// 走不到 goto 成功分支的 sleep(3)；新实现等到 DOMContentLoaded 才 sleep(3)（~3s）。
	if d, _ := m["time"].(float64); d < 2.9 {
		t.Fatalf("媒体文件导航未走 goto 成功分支（耗时 %.2fs，应 ≥3s 即含 sleep(3)）——仍在等 load 事件", d)
	}
}
