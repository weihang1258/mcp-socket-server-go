package mcpbridge

// 工具描述只讲两件事：什么时候用、怎么填参数/读返回。
// 描述里出现别的工具名 = 把别的工具的职责写进本工具，模型会照描述去串工具，
// 而不是按当前工具的参数语义正确调用（2026-12-07 用户要求）。

import (
	"strings"
	"testing"
)

func TestToolDescriptionsDoNotNameOtherTools(t *testing.T) {
	tools := listAllTools(t)
	names := make([]string, 0, len(tools))
	for _, tl := range tools {
		names = append(names, tl.Name)
	}
	for _, tl := range tools {
		for _, other := range names {
			if other == tl.Name {
				continue
			}
			if strings.Contains(tl.Description, other) {
				t.Errorf("%s: 描述提到别的工具 %q，应只描述本工具的用法", tl.Name, other)
			}
		}
	}
}

// 指向别的工具的措辞同样是越界：把读者的注意力引到别处，本工具反而没说清。
func TestToolDescriptionsHaveNoCrossToolPointers(t *testing.T) {
	banned := []string{"请用", "配对使用", "那个用", "改用", "交给", "替代它"}
	for _, tl := range listAllTools(t) {
		for _, bad := range banned {
			if strings.Contains(tl.Description, bad) {
				t.Errorf("%s: 描述含跨工具指路措辞 %q", tl.Name, bad)
			}
		}
	}
}
