package aiops

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/TeaOSLab/EdgeAPI/internal/bgp"
)

type historySource struct{ fakeSource }

func (historySource) RecentChangeSets(int) (any, error) {
	return []map[string]any{{"id": "cs1", "action": "update_global", "plan": map[string]any{"password": "hunter2"}}}, nil
}
func (historySource) RecentJobs(int) (any, error) { return []any{}, nil }

func TestAsk_ToolLoop(t *testing.T) {
	src := historySource{fakeSource{inv: bgp.SeedInventory(), obs: map[string]json.RawMessage{}}}
	reg := NewRegistry(src)
	var requests []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			t.Errorf("path = %s", r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer k-test" {
			t.Errorf("authorization = %q", got)
		}
		raw, _ := io.ReadAll(r.Body)
		var req map[string]any
		_ = json.Unmarshal(raw, &req)
		requests = append(requests, req)
		w.Header().Set("Content-Type", "application/json")
		if len(requests) == 1 {
			_, _ = io.WriteString(w, `{"id":"c1","object":"chat.completion","created":1,"model":"m","choices":[{"index":0,"finish_reason":"tool_calls","message":{"role":"assistant","content":null,"tool_calls":[
				{"id":"t1","type":"function","function":{"name":"recent_change_sets","arguments":"{\"limit\":5}"}},
				{"id":"t2","type":"function","function":{"name":"delete_everything","arguments":"{}"}},
				{"id":"t3","type":"function","function":{"name":"list_nodes","arguments":"not json"}}]}}]}`)
			return
		}
		_, _ = io.WriteString(w, `{"id":"c2","object":"chat.completion","created":1,"model":"m","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"全部正常。"}}]}`)
	}))
	defer srv.Close()

	ans, err := reg.Ask(context.Background(), &ChatConfig{BaseURL: srv.URL + "/v1", APIKey: "k-test", Model: "m"}, "最近有什么变更？")
	if err != nil {
		t.Fatal(err)
	}
	if ans.Answer != "全部正常。" || len(ans.Steps) != 3 {
		t.Fatalf("answer = %+v", ans)
	}
	if ans.Steps[0].Error != "" || ans.Steps[1].Error == "" || ans.Steps[2].Error == "" {
		t.Fatalf("steps = %+v", ans.Steps)
	}
	if len(requests) != 2 {
		t.Fatalf("requests = %d", len(requests))
	}
	tools, _ := requests[0]["tools"].([]any)
	if len(tools) != len(reg.Schemas()) {
		t.Fatalf("advertised %d tools, registry has %d", len(tools), len(reg.Schemas()))
	}
	second, _ := json.Marshal(requests[1]["messages"])
	if strings.Contains(string(second), "hunter2") || !strings.Contains(string(second), "[redacted]") {
		t.Fatalf("tool result not redacted: %s", second)
	}
	if !strings.Contains(string(second), `"tool_call_id":"t2"`) {
		t.Fatalf("missing result for unknown tool: %s", second)
	}
}

func TestAsk_ErrorsAndConfig(t *testing.T) {
	reg := NewRegistry(fakeSource{inv: bgp.SeedInventory()})
	if _, err := reg.Ask(context.Background(), nil, "q"); err != ErrNotConfigured {
		t.Fatalf("nil config: %v", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"error":{"message":"invalid api key","type":"auth","code":"x","param":null}}`)
	}))
	defer srv.Close()
	_, err := reg.Ask(context.Background(), &ChatConfig{BaseURL: srv.URL, APIKey: "secret-key", Model: "m"}, "q")
	if err == nil || !strings.Contains(err.Error(), "401") || strings.Contains(err.Error(), "secret-key") {
		t.Fatalf("err = %v", err)
	}
	if _, err := reg.Ask(context.Background(), &ChatConfig{BaseURL: srv.URL, Model: "m"}, "   "); err == nil {
		t.Fatal("empty question accepted")
	}

	t.Setenv("EDGE_CP_AI_BASE_URL", "")
	t.Setenv("EDGE_CP_AI_MODEL", "m")
	if cfg, err := ChatConfigFromEnv(); cfg != nil || err != nil {
		t.Fatalf("unset base: %v %v", cfg, err)
	}
	t.Setenv("EDGE_CP_AI_BASE_URL", "ftp://x")
	if _, err := ChatConfigFromEnv(); err == nil {
		t.Fatal("ftp accepted")
	}
	t.Setenv("EDGE_CP_AI_BASE_URL", "http://127.0.0.1:11434/v1/")
	if cfg, err := ChatConfigFromEnv(); err != nil || cfg.BaseURL != "http://127.0.0.1:11434/v1" {
		t.Fatalf("cfg = %+v %v", cfg, err)
	}
}

func TestAsk_ActionTool(t *testing.T) {
	reg := NewRegistry(fakeSource{inv: bgp.SeedInventory()})
	var calls int
	var advertised []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		var req struct {
			Tools []struct {
				Function struct {
					Name string `json:"name"`
				} `json:"function"`
			} `json:"tools"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if calls == 1 {
			for _, tl := range req.Tools {
				advertised = append(advertised, tl.Function.Name)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		if calls == 1 {
			_, _ = io.WriteString(w, `{"id":"c","object":"chat.completion","created":1,"model":"m","choices":[{"index":0,"finish_reason":"tool_calls","message":{"role":"assistant","content":null,"tool_calls":[{"id":"t1","type":"function","function":{"name":"propose_change","arguments":"{\"action\":\"drain_node\",\"target\":\"n1\",\"reason\":\"r\"}"}}]}}]}`)
			return
		}
		_, _ = io.WriteString(w, `{"id":"c","object":"chat.completion","created":1,"model":"m","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"已生成变更。"}}]}`)
	}))
	defer srv.Close()
	var got string
	tool := NewActionTool("propose_change", "d", json.RawMessage(`{"type":"object"}`), func(args json.RawMessage) (any, error) {
		got = string(args)
		return map[string]string{"change_set_id": "cs1"}, nil
	})
	ans, err := reg.Ask(context.Background(), &ChatConfig{BaseURL: srv.URL, Model: "m"}, "drain n1", tool)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, `"drain_node"`) || len(ans.Steps) != 1 || ans.Steps[0].Output == nil {
		t.Fatalf("got=%s steps=%+v", got, ans.Steps)
	}
	if !strings.Contains(strings.Join(advertised, ","), "propose_change") {
		t.Fatalf("action tool not advertised: %v", advertised)
	}
	// Without the action tool the model cannot reach it, even by name.
	calls = 0
	ans, err = reg.Ask(context.Background(), &ChatConfig{BaseURL: srv.URL, Model: "m"}, "drain n1")
	if err != nil || ans.Steps[0].Error == "" || ans.Steps[0].Output != nil {
		t.Fatalf("unoffered tool ran: %+v %v", ans, err)
	}
}
