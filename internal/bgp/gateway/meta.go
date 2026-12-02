package gateway

import (
	"encoding/json"
	"net/http"
	"sync"

	"github.com/TeaOSLab/EdgeCommon/pkg/configutils"
	"github.com/TeaOSLab/EdgeCommon/pkg/serverconfigs"
	"github.com/TeaOSLab/EdgeCommon/pkg/serverconfigs/firewallconfigs"
)

// The console's pickers (WAF checkpoints and operators, actions, storage types, charsets) come
// from the same EdgeCommon tables the nodes use, so the UI cannot drift from what a node accepts.
var (
	metaOnce sync.Once
	metaJSON []byte
	metaErr  error
)

// wafTemplateGroups lists the built-in rule groups a new WAF policy can start with.
func wafTemplateGroups() []map[string]any {
	tpl := firewallconfigs.HTTPFirewallTemplate()
	out := []map[string]any{}
	add := func(dir string, groups []*firewallconfigs.HTTPFirewallRuleGroup) {
		for _, g := range groups {
			out = append(out, map[string]any{"code": g.Code, "name": g.Name, "description": g.Description, "isOn": g.IsOn, "direction": dir})
		}
	}
	add("inbound", tpl.Inbound.Groups)
	add("outbound", tpl.Outbound.Groups)
	return out
}

func buildMeta() ([]byte, error) {
	return json.Marshal(map[string]any{
		"wafTemplateGroups":       wafTemplateGroups(),
		"wafCheckpoints":          firewallconfigs.AllCheckpoints,
		"wafOperators":            firewallconfigs.AllRuleOperators,
		"wafActions":              firewallconfigs.AllActions,
		"wafModes":                firewallconfigs.FindAllFirewallModes(),
		"wafEventLevels":          firewallconfigs.FindAllFirewallEventLevels(),
		"captchaTypes":            firewallconfigs.FindAllCaptchaTypes(),
		"cachePolicyStorageTypes": serverconfigs.AllCachePolicyStorageTypes,
		"accessLogStorageTypes":   serverconfigs.FindAllAccessLogStorageTypes(),
		"charsets":                configutils.AllCharsets,
		"commonRequestHeaders":    serverconfigs.AllHTTPCommonRequestHeaders,
		"commonResponseHeaders":   serverconfigs.AllHTTPCommonResponseHeaders,
	})
}

func (g *Gateway) meta(w http.ResponseWriter, r *http.Request) {
	if g.current(r) == nil {
		writeErr(w, http.StatusUnauthorized, "请先登录")
		return
	}
	metaOnce.Do(func() { metaJSON, metaErr = buildMeta() })
	if metaErr != nil {
		writeErr(w, http.StatusInternalServerError, "元数据不可用")
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write(metaJSON)
}
