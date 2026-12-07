package mcpbridge

// DPI 配置读写：按文件格式分成三个工具，每个只管一种格式。
// 三者都只读写文件，不重启、不碰进程；配置要生效时另行重启 DPI。

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// dpiFilePath 配置文件的绝对路径参数。
const (
	dpiFilePathJSONXsa     = dpiPath + "/xsaconf/xsa.json"
	dpiFilePathXdrTemplate = dpiPath + "/xdrconf/rule/xdr_template.json"
)

// ---- 入参 ----

type dpiJSONConfigIn struct {
	BaseIn
	File   string         `json:"file" jsonschema:"靶机上的 JSON 配置文件绝对路径，如 /opt/dpi/xsaconf/xsa.json"`
	Op     string         `json:"op" jsonschema:"get 读取 | set 修改"`
	Values map[string]any `json:"values,omitempty" jsonschema:"修改时必填：键用点号表示嵌套路径，如 {\"devinfo.province_id\": 117}；数组下标也用点号，如 \"a.0.b\""`
}

type dpiModuleConfigIn struct {
	BaseIn
	File   string         `json:"file,omitempty" jsonschema:"靶机上的 key:value 配置文件绝对路径；留空则取 syscfg.json 的 modfile 指向的模块配置文件"`
	Op     string         `json:"op" jsonschema:"get 读取 | set 修改"`
	Values map[string]any `json:"values,omitempty" jsonschema:"修改时必填：键为文件里的原始键名，如 {\"httpproto\": 1}"`
}

type dpiConfigFileIn struct {
	BaseIn
	ResourceID string `json:"resource_id" jsonschema:"配置文件资产名：白名单键（见 dpi_config_file 描述）"`
	Op         string `json:"op" jsonschema:"get 读取 | set 写入"`
	Text       string `json:"text,omitempty" jsonschema:"写入时必填：整份文件正文；空串表示清空文件"`
	Mode       string `json:"mode,omitempty" jsonschema:"写入方式：replace（缺省，覆盖）| put_if_absent（文件已存在则不动）"`
}

// ---- 出参 ----

type dpiJSONConfigData struct {
	File    string            `json:"file" jsonschema:"操作的配置文件路径"`
	Values  map[string]string `json:"values" jsonschema:"当前配置的键值对；键为点号路径，值按字符串返回"`
	Changed bool              `json:"changed" jsonschema:"true 表示本次有内容变化并已写入；false 表示无需或未写入"`
	Changes []string          `json:"changes" jsonschema:"本次实际发生的改动列表，形如 \"键: 旧值 -> 新值\""`
}

type dpiModuleConfigData struct {
	File    string            `json:"file" jsonschema:"操作的配置文件路径"`
	Values  map[string]string `json:"values" jsonschema:"当前配置的键值对"`
	Changed bool              `json:"changed" jsonschema:"true 表示本次有内容变化并已写入"`
	Changes []string          `json:"changes" jsonschema:"本次实际发生的改动列表"`
}

type dpiConfigFileData struct {
	ResourceID  string `json:"resource_id" jsonschema:"配置文件资产名"`
	File        string `json:"file" jsonschema:"配置文件路径"`
	Text        string `json:"text" jsonschema:"文件当前正文"`
	SHA256      string `json:"sha256" jsonschema:"读取时返回当前内容哈希；写入时返回写入后哈希"`
	Changed     bool   `json:"changed" jsonschema:"true 表示内容变化并已写入；false 表示内容一致或按 mode 跳过"`
	RuleCount   int    `json:"rule_count" jsonschema:"非空行条数"`
	BeforeSHA26 string `json:"before_sha256,omitempty" jsonschema:"写入前的哈希；仅在写入时返回"`
}

// ---- 注册 ----

// configAssetNames 白名单资产名，按文件类型分组标注在描述里（只列本工具的取值）。
const configAssetNames = "eu_plc | pcapdump | mirr | vpn_block（策略规则，按行）| " +
	"house_ipsegs | pcip_ipsegs | overseaip_ipsegs | bzip_ipsegs（IP 段）| " +
	"commem_ini | access_log | xdr_filter（其他配置）"

func (b *Bridge) registerDpiConfigTools(s *mcp.Server) {
	addTyped(s, write("dpi_json_config",
		"读写 JSON 配置文件",
		"读取或修改靶机上的嵌套 JSON 配置文件（如 xsa.json、xdr_template.json）。什么时候用：要看或改这类 JSON 里的配置项时。op=get 返回拍平后的点号键值；op=set 按键写入，只写有差异的项，无差异时不落盘。本工具不重启任何进程。返回 data{file,values,changed,changes}。"),
		func(ctx context.Context, a dpiJSONConfigIn) Envelope[dpiJSONConfigData] {
			if a.File == "" {
				return allFailedEnvelope[dpiJSONConfigData](a.Targets, "file 必填", ErrBusiness)
			}
			switch a.Op {
			case "get":
				return runEnvelope[dpiJSONConfigData](b, ctx, a.BaseIn, "dpi_json_config",
					map[string]any{"file": a.File, "op": a.Op}, LkNone, "", true,
					func(c *Client) (any, error) { return jsonConfigGet(c, a.File) })
			case "set":
				if len(a.Values) == 0 {
					return allFailedEnvelope[dpiJSONConfigData](a.Targets, "op=set 时 values 必填且不能为空", ErrBusiness)
				}
				return runEnvelope[dpiJSONConfigData](b, ctx, a.BaseIn, "dpi_json_config",
					map[string]any{"file": a.File, "op": a.Op, "keys": len(a.Values)}, LkFileIO, "", false,
					func(c *Client) (any, error) { return jsonConfigSet(c, a.File, a.Values) })
			}
			return allFailedEnvelope[dpiJSONConfigData](a.Targets, "op 只能是 get | set", ErrBusiness)
		})

	addTyped(s, write("dpi_module_config",
		"读写模块配置文件",
		"读取或修改靶机上的模块配置文件（形如 key: value 的文本，不是 JSON）。什么时候用：要开关 DPI 模块时。file 留空则用 syscfg.json 的 modfile 指向的当前模块配置文件。op=get 返回值；op=set 按原始键写入：缺失即追加、相同跳过、不同改写。本工具不重启任何进程。返回 data{file,values,changed,changes}。"),
		func(ctx context.Context, a dpiModuleConfigIn) Envelope[dpiModuleConfigData] {
			switch a.Op {
			case "get":
				return runEnvelope[dpiModuleConfigData](b, ctx, a.BaseIn, "dpi_module_config",
					map[string]any{"file": a.File, "op": a.Op}, LkNone, "", true,
					func(c *Client) (any, error) { return moduleConfigGet(c, a.File) })
			case "set":
				if len(a.Values) == 0 {
					return allFailedEnvelope[dpiModuleConfigData](a.Targets, "op=set 时 values 必填且不能为空", ErrBusiness)
				}
				return runEnvelope[dpiModuleConfigData](b, ctx, a.BaseIn, "dpi_module_config",
					map[string]any{"file": a.File, "op": a.Op, "keys": len(a.Values)}, LkFileIO, "", false,
					func(c *Client) (any, error) { return moduleConfigSet(c, a.File, a.Values) })
			}
			return allFailedEnvelope[dpiModuleConfigData](a.Targets, "op 只能是 get | set", ErrBusiness)
		})

	addTyped(s, write("dpi_config_file",
		"读写整份配置文件",
		"读取或整份写入靶机上的一份白名单配置文件。什么时候用：要看或整体替换 IP 段、策略规则、ini 等文本文件时。resource_id 取 "+configAssetNames+"。op=get 返回正文与 sha256；op=set 整份写入，内容相同不落盘。本工具不重启任何进程。返回 data{resource_id,file,text,sha256,changed,rule_count}。"),
		func(ctx context.Context, a dpiConfigFileIn) Envelope[dpiConfigFileData] {
			path, ok := policyFiles[a.ResourceID]
			if !ok {
				return allFailedEnvelope[dpiConfigFileData](a.Targets, "resource_id 不在白名单: "+a.ResourceID, ErrBusiness)
			}
			switch a.Op {
			case "get":
				return runEnvelope[dpiConfigFileData](b, ctx, a.BaseIn, "dpi_config_file",
					map[string]any{"resource_id": a.ResourceID, "op": a.Op}, LkNone, "", true,
					func(c *Client) (any, error) { return configFileGet(c, a.ResourceID, path) })
			case "set":
				mode := orDefaultStr(a.Mode, "replace")
				if mode != "replace" && mode != "put_if_absent" {
					return allFailedEnvelope[dpiConfigFileData](a.Targets, "mode 只能是 replace | put_if_absent", ErrBusiness)
				}
				return runEnvelope[dpiConfigFileData](b, ctx, a.BaseIn, "dpi_config_file",
					map[string]any{"resource_id": a.ResourceID, "op": a.Op, "mode": mode}, LkFileIO, "", false,
					func(c *Client) (any, error) { return configFileSet(c, a.ResourceID, path, a.Text, mode) })
			}
			return allFailedEnvelope[dpiConfigFileData](a.Targets, "op 只能是 get | set", ErrBusiness)
		})
}

// ---- JSON 配置 ----

// readJSONFlat 读 JSON 文件并拍平成点号路径。
func readJSONFlat(c *Client, file string) (map[string]string, error) {
	raw, err := shellOK(c, "cat "+shQuote(file))
	if err != nil {
		return nil, fmt.Errorf("读取 %s 失败: %w", file, err)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		return nil, fmt.Errorf("解析 %s 失败: %w", file, err)
	}
	flat := map[string]string{}
	flattenJSON("", doc, flat)
	return flat, nil
}

func jsonConfigGet(c *Client, file string) (any, error) {
	flat, err := readJSONFlat(c, file)
	if err != nil {
		return nil, err
	}
	return dpiJSONConfigData{File: file, Values: flat, Changes: []string{}}, nil
}

// jsonConfigSet 只写有差异的键；值全部相同时不落盘。
// 读不到/解析失败必须中止：当成空文档会让所有键走"新增"，写坏配置还报成功。
func jsonConfigSet(c *Client, file string, kv map[string]any) (any, error) {
	cur, err := readJSONFlat(c, file)
	if err != nil {
		return nil, err
	}
	changes := []string{}
	write := map[string]any{}
	for k, v := range kv {
		want := fmt.Sprint(v)
		old, has := cur[k]
		if has && strings.TrimSpace(old) == strings.TrimSpace(want) {
			continue
		}
		if !has {
			old = "(missing)"
		}
		changes = append(changes, k+": "+old+" -> "+want)
		write[k] = v
	}
	if len(write) == 0 {
		return dpiJSONConfigData{File: file, Values: cur, Changed: false, Changes: []string{}}, nil
	}
	if err := setJSONPaths(c, file, write); err != nil {
		return nil, err
	}
	cur, err = readJSONFlat(c, file)
	if err != nil {
		return nil, err
	}
	return dpiJSONConfigData{File: file, Values: cur, Changed: true, Changes: changes}, nil
}

// ---- 模块配置（key:value 文本）----

// moduleConfigPath 取入参路径；留空时按 syscfg.json 的 modfile 解析。
func moduleConfigPath(c *Client, file string) (string, error) {
	if file != "" {
		return file, nil
	}
	mf, ok := modfileOfOK(c)
	if !ok || mf == "" {
		return "", fmt.Errorf("读取 syscfg.json 的 modfile 失败，无法确定模块配置文件")
	}
	return dpiPath + "/" + mf, nil
}

func moduleConfigGet(c *Client, file string) (any, error) {
	path, err := moduleConfigPath(c, file)
	if err != nil {
		return nil, err
	}
	cur, err := readKVFileOK(c, path)
	if err != nil {
		return nil, fmt.Errorf("读取 %s 失败: %w", path, err)
	}
	vals := map[string]string{}
	for k, v := range cur {
		vals[k] = v
	}
	return dpiModuleConfigData{File: path, Values: vals, Changes: []string{}}, nil
}

func moduleConfigSet(c *Client, file string, kv map[string]any) (any, error) {
	path, err := moduleConfigPath(c, file)
	if err != nil {
		return nil, err
	}
	cur, err := readKVFileOK(c, path)
	if err != nil {
		return nil, fmt.Errorf("读取 %s 失败: %w", path, err)
	}
	changes := []string{}
	for k, v := range kv {
		want := fmt.Sprint(v)
		curV, has := cur[k]
		switch {
		case !has:
			if _, err := shellOK(c, fmt.Sprintf("echo %s:%s >> %s", shQuote(k), shQuote(want), shQuote(path))); err != nil {
				return nil, fmt.Errorf("写入 %s 失败: %w", k, err)
			}
			changes = append(changes, k+": (missing) -> "+want)
		case strings.TrimSpace(curV) == strings.TrimSpace(want):
			// 相同不动
		default:
			if _, err := shellOK(c, fmt.Sprintf("sed -i 's/^%s:.*/%s:%s/' %s", k, k, want, shQuote(path))); err != nil {
				return nil, fmt.Errorf("修改 %s 失败: %w", k, err)
			}
			changes = append(changes, k+": "+curV+" -> "+want)
		}
	}
	after, err := readKVFileOK(c, path)
	if err != nil {
		return nil, fmt.Errorf("写入后读取 %s 失败: %w", path, err)
	}
	vals := map[string]string{}
	for k, v := range after {
		vals[k] = v
	}
	return dpiModuleConfigData{File: path, Values: vals, Changed: len(changes) > 0, Changes: changes}, nil
}

// ---- 白名单配置文件（整文件文本）----

func configFileGet(c *Client, id, path string) (any, error) {
	raw, err := readFileB64(c, path)
	if err != nil {
		return nil, err
	}
	return dpiConfigFileData{ResourceID: id, File: path, Text: raw, SHA256: sha256Hex([]byte(raw)),
		RuleCount: len(splitRuleLines(raw))}, nil
}

func configFileSet(c *Client, id, path, text, mode string) (any, error) {
	before, err := readFileB64(c, path)
	if err != nil {
		// 目标文件可能本来就不存在（put_if_absent 场景）；内容比较按空处理，
		// 但读取失败的其他原因不能吞：用 isfile 区分。
		exists, eerr := fileExists(c, path)
		if eerr != nil {
			return nil, err
		}
		if exists {
			return nil, err
		}
		before = ""
	}
	if mode == "put_if_absent" && before != "" {
		return dpiConfigFileData{ResourceID: id, File: path, Text: before, SHA256: sha256Hex([]byte(before)),
			Changed: false, RuleCount: len(splitRuleLines(before))}, nil
	}
	if before == text {
		return dpiConfigFileData{ResourceID: id, File: path, Text: before, SHA256: sha256Hex([]byte(before)),
			Changed: false, RuleCount: len(splitRuleLines(before))}, nil
	}
	if err := writeFileB64(c, path, text); err != nil {
		return nil, err
	}
	return dpiConfigFileData{ResourceID: id, File: path, Text: text, SHA256: sha256Hex([]byte(text)),
		Changed: true, RuleCount: len(splitRuleLines(text)),
		BeforeSHA26: sha256Hex([]byte(before))}, nil
}
