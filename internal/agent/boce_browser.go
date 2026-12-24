package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/chromedp"
)

// 重定向/弹窗拨测（boce.py PyppeteerChecker → chromedp，设计 §12#3）。
// 判定逐条对齐：
//   - goto 成功后固定 sleep(3)
//   - 重定向成功 = framenavigated 跳转 URL 集合非空 或 request 计数>1
//   - "弹窗"与未知模式恒失败（Python 未实现）
//   - 仅异常含 "Connection is closed" 时关 browser 重启重试一次（首尝仅记 exceptions）
//   - ERR_TOO_MANY_REDIRECTS 只是 goto 异常日志，非判定条件
//   - 统计由 run_multiple 语义整体覆写（total=count/fail 计一次/真实耗时）

var (
	browserMu       sync.Mutex
	browserCtx      context.Context
	browserCancel   context.CancelFunc
	browserExecPath string
)

// pythonChromeArgs boce.py:201-213 的启动参数（headless 由 allocator 另加）。
// 有意去掉 boce.py 的 --disable-software-rasterizer：它和 --disable-gpu、
// --single-process 三者同时存在时，chromium 71 在真实页面渲染阶段 GPU channel
// 初始化失败并 _exit(1)（真机 10.12.131.183 复现：三参数同在 0/3，去掉任一项 3/3）。
// 崩溃表现为 "[拨测] goto 异常: browser process exited: exit status 1: context canceled"，
// count=N 时只有首轮侥幸成功、其余全败（success 恒为 1）。
var pythonChromeArgs = []string{
	"--no-sandbox",
	"--disable-gpu",
	"--disable-dev-shm-usage",
	"--disable-setuid-sandbox",
	"--single-process",
	"--disable-accelerated-2d-canvas",
	"--disable-accelerated-jpeg-decoding",
	"--disable-accelerated-mjpeg-decode",
	"--disable-gpu-compositing",
	"--disable-gpu-sandbox",
}

// getBrowser 懒加载全局 browser（对齐 get_global_loop_and_browser：复用不重建）。
func getBrowser(chromiumPath string) (context.Context, error) {
	browserMu.Lock()
	defer browserMu.Unlock()
	if browserCtx != nil && browserExecPath == chromiumPath {
		return browserCtx, nil
	}
	if browserCtx != nil { // 路径变了：关旧
		browserCancel()
		browserCtx = nil
	}
	opts := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.ExecPath(chromiumPath),
		chromedp.Flag("headless", true),
	)
	for _, a := range pythonChromeArgs {
		opts = append(opts, chromedp.Flag(strings.TrimPrefix(a, "--"), true))
	}
	allocCtx, acancel := chromedp.NewExecAllocator(context.Background(), opts...)
	newBrowserCtx, bcancel := chromedp.NewContext(allocCtx)
	// 启动即拉起（首次 goto 也会拉起，但提前失败更早暴露）；首跑 ctx 不得带超时
	if _, err := chromedp.Run[chromedp.Void](newBrowserCtx, chromedp.Steps()); err != nil {
		acancel()
		browserCancel = nil
		return nil, err
	}
	browserCtx = newBrowserCtx
	browserCancel = func() { acancel(); bcancel() }
	browserExecPath = chromiumPath
	return browserCtx, nil
}

// closeBrowser 关 browser 并置空（Python BrowserManager：close 失败也置 None）。
func closeBrowser() {
	browserMu.Lock()
	defer browserMu.Unlock()
	if browserCancel != nil {
		browserCancel()
		browserCancel = nil
	}
	browserCtx = nil
}

// boceBrowser 重定向/弹窗/未知模式。count/timeout 缺省解析已在 doBoce 完成（boce() 签名默认）。
func boceBrowser(payload []byte, mode string, count, timeout int) ([]byte, error) {
	var req struct {
		Url      string `json:"url"`
		Chromium string `json:"chromium_path"`
	}
	if err := json.Unmarshal(payload, &req); err != nil {
		return nil, err
	}
	var chromium string
	if req.Chromium != "" {
		chromium = req.Chromium
	} else {
		chromium = effectiveChromium("") // 保留 SOCKETSTACK_TEST_CHROMIUM 测试钩子
	}

	start := time.Now()
	success := 0
	// Python boce.py:401-407 `asyncio.gather(*tasks)` —— count 次拨测是**并行**的。
	// 串行 for 循环会让 count=100 耗时 ≈ count×(goto+3s)，直接撞穿桥的 timeout+10；
	// 并发后总耗时≈单次耗时，与 Python 对齐。
	// 但并发必须有上限：count=100 时 100 个标签页同时建，在 --single-process 的
	// chromium 里排队，「建标签页」一步就要 2.7s（真机 183 实测 tab med 2752ms），
	// 把 timeout 预算吃光 → 导航还没开始就超时（count=100 timeout=3 只有 70/100）。
	// 限到 30 后同机同参数 100/100 连续 11 轮通过，总耗时 6.0s 反而比不限并发的 7.3s 短。
	// 上限只管「同时在跑的标签页数」，不是串行：count 次仍全并行提交、按窗口放行。
	sem := make(chan struct{}, min(count, boceBrowserMaxParallel))
	var wg sync.WaitGroup
	var mu sync.Mutex
	for i := 0; i < count; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			ok := boceRunOnceFn(chromium, req.Url, timeout, mode)
			mu.Lock()
			if ok {
				success++
			}
			mu.Unlock()
		}()
	}
	wg.Wait()
	fail := count - success
	ratio := 0.0
	if count > 0 {
		ratio = float64(success) / float64(count) * 100
	}
	return dt131Frame(boceResult{
		Total: count, Success: success, Fail: fail,
		Time:         round4(time.Since(start).Seconds()),
		SuccessRatio: fmt.Sprintf("%.2f%%", ratio),
	}), nil
}

// boceBrowserMaxParallel 重定向模式的标签页并发上限。见 boceBrowser 内注释：
// 不限并发时 count=100 的建标签页耗时（183 上 2.7s）会吃掉 timeout 预算。
// 真机 183 实测 2/3/5/8/10/15/20/30/40/50/60/80 全档 100/100，取 30 留余量
// 给更慢的机器（147 比 183 快 2.3-3.3 倍，183 是较慢的一侧）。
const boceBrowserMaxParallel = 30

// boceRunOnceFn 单次拨测注入点（测试用；生产恒 runSingleRedirect）。
var boceRunOnceFn = runSingleRedirect

// runSingleRedirect 单次拨测。Python 仅异常串含 "Connection is closed" 且非 retry 才
// 关 browser 重试一次（boce.py:380-389）；判定失败直接返回不重试。
func runSingleRedirect(chromiumPath, url string, timeout int, mode string) bool {
	ok, connClosed := runSingleOnce(chromiumPath, url, timeout, mode)
	if !connClosed {
		return ok // 判定失败/普通异常都不重试（Python 只对 "Connection is closed" 重试）
	}
	log.Printf("[pyppeteer拨测] 检测到browser已关闭，尝试重启browser并重试一次")
	closeBrowser()
	if _, err := getBrowser(chromiumPath); err != nil {
		log.Printf("[pyppeteer拨测] 重启 browser 失败: %v", err)
		return false
	}
	ok, _ = runSingleOnce(chromiumPath, url, timeout, mode)
	return ok
}

// isConnClosedErr Python "Connection is closed" 在 chromedp 侧的等价错误族
// （websocket 断开 / browser 进程中途死亡 / context 因 browser ctx 取消而结束）。
func isConnClosedErr(err error) bool {
	if err == nil {
		return false
	}
	s := err.Error()
	for _, k := range []string{
		"Connection is closed", "connection closed", "browser has been closed",
		"context canceled", "websocket: close", "EOF", "broken pipe",
	} {
		if strings.Contains(s, k) {
			return true
		}
	}
	return false
}

// runSingleOnce 单次判定。返回 (判定结果, browser 连接类故障)——
// 后者才触发重试（Python "Connection is closed"，含 browser 中途死亡，boce.py:380-389）。
func runSingleOnce(chromiumPath, url string, timeout int, mode string) (bool, bool) {
	if mode != "重定向" {
		log.Printf("[拨测] %s 模式未实现，判定为失败", mode)
		return false, false
	}
	bctx, err := getBrowser(chromiumPath)
	if err != nil {
		log.Printf("[拨测] browser 启动失败: %v", err)
		return false, isConnClosedErr(err)
	}
	tabCtx, cancel := chromedp.NewContext(bctx)
	defer cancel()
	// 建标签页必须落在预算之外：chromedp.NewContext 只是包一层 ctx，真正建
	// target 发生在第一次用它的动作里（Events/Run 内的 initContextTarget）——
	// 真机 183 实测 100 并发时建标签页耗时中位 2.4s，若把 timeout 预算从
	// NewContext 处就开始计，导航还没开始预算已经烧光（日志表现为
	// 「耗时 0.00s、发起 0 次 request、context deadline exceeded」）。
	// Python boce.py:334-336 的 asyncio.wait_for 只包 page.goto，
	// newPage() 在 wait_for 之外，语义与本处一致。
	if _, err := chromedp.Run[chromedp.Void](tabCtx, chromedp.Steps()); err != nil {
		log.Printf("[拨测] 新建标签页失败: %v", err)
		return false, isConnClosedErr(err)
	}
	ctx, cancel2 := context.WithTimeout(tabCtx, time.Duration(timeout)*time.Second)
	defer cancel2()

	var mu sync.Mutex
	jumped := false
	requests := 0
	sawMain := false

	// 事件订阅必须独立于导航 timeout 预算：Python 把 page.on('framenavigated')/
	// page.on('request') 挂在 page 上，asyncio.wait_for 只包 page.goto，
	// goto 之后的 sleep(3) 里 request 照常计数（boce.py:333-341）。
	// 共用 timeout ctx 时，导航越慢订阅越先到期，判定窗口内的 request 全漏计，
	// requests>1 恒不成立 → 导航成功也判失败。真机 183 count=100 timeout=3 实测：
	// 共用 45/52 次误判，分离后 0/0。
	evCtx, evCancel := context.WithCancel(tabCtx)
	defer evCancel()

	// 先订阅（SDK 缓冲事件，导航后消费也能看到；对齐 example_test.go:261 注释）
	navigated := chromedp.Events(evCtx, page.FrameNavigated)
	requestsEv := chromedp.Events(evCtx, network.RequestWillBeSent)
	done := make(chan struct{})
	done2 := make(chan struct{})
	go func() {
		defer close(done)
		for ev, err := range navigated {
			if err != nil {
				return
			}
			frameURL := ""
			if ev.Frame != nil {
				frameURL = ev.Frame.URL
			}
			mu.Lock()
			// Python handler 在 newPage 后挂载——初始 about:blank 事件天然不可见；
			// 主帧到达前的 about:blank 视为该初始事件，之后的一律计入（iframe 跳转 quirk）
			if frameURL == url {
				sawMain = true
			}
			if frameURL == "about:blank" && !sawMain {
				mu.Unlock()
				continue
			}
			if frameURL != "" && frameURL != url {
				jumped = true
			}
			mu.Unlock()
		}
	}()
	go func() {
		defer close(done2)
		for _, err := range requestsEv {
			if err != nil {
				return
			}
			mu.Lock()
			requests++
			mu.Unlock()
		}
	}()

	start := time.Now()
	// 对齐 pyppeteer waitUntil='domcontentloaded'：python 等的是主帧生命周期
	// DOMContentLoaded（navigator_watcher.py: `'domcontentloaded': 'DOMContentLoaded'`，
	// 且要求 frame loaderId 已换新），不是 chromedp.Navigate 默认的 load 事件。
	// 差别在媒体文件上最明显：直接访问 .mp4/.ogg 时 load 阶段被 chromium 中止，
	// 旧实现拿到 ERR_ABORTED 就立刻判定（此刻只发出 1 个 request → 恒判失败），
	// 真机 147 实测 Go 1/6 成功、原版 pyppeteer 5/5 成功且各发 3 个 request。
	// 不用 WaitReady("document")（非 CSS 选择器，会挂到 ctx 超时——真机实测 30s）
	_, err = chromedp.Run[chromedp.Void](ctx, navigateDomContent(url))
	if err != nil {
		if strings.Contains(err.Error(), "ERR_TOO_MANY_REDIRECTS") {
			log.Printf("[拨测] 检测到循环重定向") // 仅日志，非判定条件（对齐 Python）
		} else {
			log.Printf("[拨测] goto 异常: %v", err)
		}
	} else {
		time.Sleep(3 * time.Second) // Python goto 成功后固定 sleep(3)
	}
	// 判定先于 cancel：迭代器存活期间缓冲事件持续被消费，select 竞态不丢尾事件
	//（cdproto types.go:113-125 ctx.Done 与事件就绪随机）
	mu.Lock()
	ok := jumped || requests > 1
	mu.Unlock()
	log.Printf("[拨测] 本次 run_single 共发起 %d 次 request, 耗时 %.2fs", requests, time.Since(start).Seconds())
	evCancel()
	<-done
	<-done2
	cancel2()
	return ok, isConnClosedErr(err)
}

// navigateDomContent 提交导航并等主帧的 DOMContentLoaded，对齐
// pyppeteer goto(waitUntil='domcontentloaded')（navigator_watcher.py）：
//   - Page.navigate 的 errorText 立即报错（原版 goto 也在提交处抛）；
//   - 之后不等 load 事件：直接访问媒体文件时 load 阶段会被 chromium 中止
//     （ERR_ABORTED），等 load 就会提前失败、判 0 跳转 1 request → 恒判失败。
//     真机 147 实测：Go 旧实现 1/6 成功，原版 pyppeteer 5/5 成功。
//   - 只认「loaderId 已换新」的主帧 DOMContentLoaded，对齐原版
//     `_frame._loaderId == self._initialLoaderId` 时直接 return 的语义。
func navigateDomContent(urlstr string) chromedp.Action[chromedp.Void] {
	return func(ctx context.Context, t *chromedp.Target) (chromedp.Void, error) {
		var mainFrame cdp.FrameID
		var initialLoader cdp.LoaderID
		if tree, err := cdp.Call(ctx, t, page.GetFrameTree, cdp.Empty{}); err == nil &&
			tree.FrameTree != nil && tree.FrameTree.Frame != nil {
			mainFrame = tree.FrameTree.Frame.ID
			initialLoader = tree.FrameTree.Frame.LoaderID
		}
		// 先订阅再导航：Subscribe 返回即开始缓冲，不会漏掉 DOMContentLoaded
		lifecycle := cdp.Events(ctx, t, page.LifecycleEvent)
		res, err := cdp.Call(ctx, t, page.Navigate, page.NavigateParams{URL: urlstr})
		if err != nil {
			return chromedp.Void{}, err
		}
		if res.ErrorText != "" {
			return chromedp.Void{}, &chromedp.LoadError{ErrorText: res.ErrorText}
		}
		for ev, err := range lifecycle {
			if err != nil {
				return chromedp.Void{}, err // ctx 到期（原版 Navigation Timeout）
			}
			if ev.Name != "DOMContentLoaded" || ev.LoaderID == "" || ev.LoaderID == initialLoader {
				continue
			}
			if mainFrame != "" && ev.FrameID != mainFrame {
				continue // 只认主帧（原版 _checkLifecycle 从 _frame 起算）
			}
			return chromedp.Void{}, nil
		}
		return chromedp.Void{}, ctx.Err()
	}
}
