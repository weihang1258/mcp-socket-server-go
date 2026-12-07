package mcpbridge

// 三个配置工具的新契约：op 决定动作，不靠字段有无猜。
// get 只读、不写、不碰进程；set 返回 changed 与逐项差异。

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// runTool runs one tool body against a mock agent and returns its data.
func runTool[T any](t *testing.T, addr string, fn func(c *Client) (any, error)) T {
	t.Helper()
	raw := newTestBridge(t).runBatchResults(context.Background(), []string{addr}, portOf(addr),
		LkSystem, "", false, 10, fn)
	if !raw[0].Ok {
		t.Fatalf("工具失败: %v", raw[0].Err)
	}
	return raw[0].Data.(T)
}

// jsonConfigGet 只发出 cat，不允许任何写盘或进程操作。
func TestJSONConfigGetOnlyReads(t *testing.T) {
	var cmds []string
	m := newMockServer(t, func(dt int32, payload []byte, w *mockConnIO) {
		if dt == 14 {
			w.text(`"1.9.29"`)
			return
		}
		if dt != 1 {
			return
		}
		var p map[string]string
		json.Unmarshal(payload, &p)
		cmds = append(cmds, p["args"])
		cmdReply(w, 0, `{"devinfo":{"province_id":117}}`, "")
	})
	out := runTool[dpiJSONConfigData](t, m.Addr, func(c *Client) (any, error) {
		return jsonConfigGet(c, dpiFilePathJSONXsa)
	})
	if out.Values["devinfo.province_id"] != "117" {
		t.Fatalf("values: %+v", out.Values)
	}
	for _, cmd := range cmds {
		if !strings.HasPrefix(cmd, "cat ") {
			t.Fatalf("get 执行了非读取命令: %q", cmd)
		}
	}
}

// 值没变时必须 changed=false，且不写盘、不重启。
func TestJSONConfigSetUnchangedWritesNothing(t *testing.T) {
	var wrote bool
	m := newMockServer(t, func(dt int32, payload []byte, w *mockConnIO) {
		switch dt {
		case 14:
			w.text(`"1.9.29"`)
		case 1:
			var p map[string]string
			json.Unmarshal(payload, &p)
			if strings.Contains(p["args"], "python3 -c") {
				wrote = true
			}
			cmdReply(w, 0, `{"devinfo":{"province_id":117}}`, "")
		case 21, 22, 24:
			wrote = true
		}
	})
	out := runTool[dpiJSONConfigData](t, m.Addr, func(c *Client) (any, error) {
		return jsonConfigSet(c, dpiFilePathJSONXsa, map[string]any{"devinfo.province_id": 117})
	})
	if out.Changed || len(out.Changes) != 0 {
		t.Fatalf("值相同却报改动: %+v", out)
	}
	if wrote {
		t.Fatal("值相同却写了盘")
	}
}

// changed 必须逐项列出 before -> after。
func TestJSONConfigSetReportsChanges(t *testing.T) {
	m := newMockServer(t, func(dt int32, payload []byte, w *mockConnIO) {
		switch dt {
		case 14:
			w.text(`"1.9.29"`)
		case 1:
			var p map[string]string
			json.Unmarshal(payload, &p)
			cmdReply(w, 0, `{"devinfo":{"province_id":117}}`, "")
		case 21:
			w.text("21 ok")
		case 22:
			w.text("22 ok")
		case 24:
			w.text("24 ok")
		}
	})
	out := runTool[dpiJSONConfigData](t, m.Addr, func(c *Client) (any, error) {
		return jsonConfigSet(c, dpiFilePathJSONXsa, map[string]any{"devinfo.province_id": 118})
	})
	if !out.Changed || len(out.Changes) != 1 {
		t.Fatalf("应报 1 项改动: %+v", out)
	}
	if out.Changes[0] != "devinfo.province_id: 117 -> 118" {
		t.Fatalf("改动文案: %q", out.Changes[0])
	}
}

// 读不到配置时必须失败——把"读不到"当空文档会写坏配置。
func TestJSONConfigSetFailsWhenUnreadable(t *testing.T) {
	m := newMockServer(t, func(dt int32, payload []byte, w *mockConnIO) {
		if dt == 14 {
			w.text(`"1.9.29"`)
			return
		}
		if dt == 1 {
			timeoutReply(w)
		}
	})
	raw := newTestBridge(t).runBatchResults(context.Background(), []string{m.Addr}, portOf(m.Addr),
		LkSystem, "", false, 10, func(c *Client) (any, error) {
			return jsonConfigSet(c, dpiFilePathJSONXsa, map[string]any{"devinfo.province_id": 118})
		})
	if raw[0].Ok {
		t.Fatalf("读不到配置却报成功: %+v", raw[0])
	}
}

// 模块配置是 key:value 文本：解析、比较、缺失即追加。
func TestModuleConfigGetAndSet(t *testing.T) {
	current := "httpproto: 1\n# 注释\n"
	var appended string
	m := newMockServer(t, func(dt int32, payload []byte, w *mockConnIO) {
		switch dt {
		case 14:
			w.text(`"1.9.29"`)
		case 1:
			var p map[string]string
			json.Unmarshal(payload, &p)
			cmd := p["args"]
			if strings.Contains(cmd, "syscfg.json") {
				cmdReply(w, 0, `{"modfile":"modcfg.txt"}`, "")
				return
			}
			if strings.HasPrefix(cmd, "echo ") {
				appended = cmd
				cmdReply(w, 0, "", "")
				return
			}
			cmdReply(w, 0, current, "")
		}
	})
	got := runTool[dpiModuleConfigData](t, m.Addr, func(c *Client) (any, error) {
		return moduleConfigGet(c, "")
	})
	if got.Values["httpproto"] != "1" {
		t.Fatalf("get values: %+v", got.Values)
	}
	out := runTool[dpiModuleConfigData](t, m.Addr, func(c *Client) (any, error) {
		return moduleConfigSet(c, "", map[string]any{"dns": "1"})
	})
	if !out.Changed || len(out.Changes) != 1 || !strings.Contains(out.Changes[0], "(missing) -> 1") {
		t.Fatalf("缺失项应追加并报告: %+v", out)
	}
	if !strings.Contains(appended, "dns") || !strings.Contains(appended, ">>") {
		t.Fatalf("追加命令: %q", appended)
	}
}

// 整文件工具：op=get 读文本与 sha256；op=set 相同内容 changed=false。
func TestConfigFileGetAndIdempotentSet(t *testing.T) {
	content := "1.1.1.0/24\n2.2.2.0/24\n"
	var writes int
	m := newMockServer(t, func(dt int32, payload []byte, w *mockConnIO) {
		switch dt {
		case 14:
			w.text(`"1.9.29"`)
		case 3:
			w.fileResp(true, gzipBytes([]byte(content)))
		case 21:
			w.text("21 ok") // 上传与下载都要握手，不算写盘
		case 22:
			writes++
			w.text("22 ok")
		case 24:
			writes++
			w.text("24 ok")
		}
	})
	got := runTool[dpiConfigFileData](t, m.Addr, func(c *Client) (any, error) {
		return configFileGet(c, "house_ipsegs", "/opt/dpi/xsaconf/rule/house_ipsegs.txt")
	})
	if got.ResourceID != "house_ipsegs" || got.Text != content || got.SHA256 != sha256Hex([]byte(content)) {
		t.Fatalf("get: %+v", got)
	}
	writes = 0
	out := runTool[dpiConfigFileData](t, m.Addr, func(c *Client) (any, error) {
		return configFileSet(c, "house_ipsegs", "/opt/dpi/xsaconf/rule/house_ipsegs.txt", content, "replace")
	})
	if out.Changed || writes != 0 {
		t.Fatalf("内容相同却写盘: %+v writes=%d", out, writes)
	}
	out = runTool[dpiConfigFileData](t, m.Addr, func(c *Client) (any, error) {
		return configFileSet(c, "house_ipsegs", "/opt/dpi/xsaconf/rule/house_ipsegs.txt", "3.3.3.0/24\n", "replace")
	})
	if !out.Changed || writes == 0 {
		t.Fatalf("内容不同应写入: %+v writes=%d", out, writes)
	}
}

// 三个配置工具都不得重启 DPI：get/set 期间出现 dpikill.sh/dpirun.sh 即为越界。
func TestConfigToolsNeverRestartDPI(t *testing.T) {
	var touched []string
	m := newMockServer(t, func(dt int32, payload []byte, w *mockConnIO) {
		switch dt {
		case 14:
			w.text(`"1.9.29"`)
		case 1:
			var p map[string]string
			json.Unmarshal(payload, &p)
			if strings.Contains(p["args"], "dpikill.sh") || strings.Contains(p["args"], "dpirun.sh") {
				touched = append(touched, p["args"])
			}
			cmdReply(w, 0, `{"modfile":"modcfg.txt"}`, "")
		}
	})
	runTool[dpiModuleConfigData](t, m.Addr, func(c *Client) (any, error) { return moduleConfigGet(c, "") })
	runTool[dpiModuleConfigData](t, m.Addr, func(c *Client) (any, error) {
		return moduleConfigSet(c, "", map[string]any{"dns": "1"})
	})
	if len(touched) != 0 {
		t.Fatalf("配置工具碰了进程: %v", touched)
	}
}
