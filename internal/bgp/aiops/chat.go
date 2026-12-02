package aiops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/TeaOSLab/EdgeAPI/internal/bgp"
	"github.com/openai/openai-go/v3"
	"github.com/openai/openai-go/v3/option"
	"github.com/openai/openai-go/v3/shared"
)

// The question-answering tier talks to any OpenAI-compatible chat completions endpoint
// (OpenAI, vLLM, Ollama, DeepSeek, Qwen …) through the official openai-go SDK, with
// function calling. The
// model only ever sees the registry's read-only tools, and every tool result passes through
// bgp.Redact before it leaves the process.

// ErrNotConfigured means no model endpoint is configured.
var ErrNotConfigured = errors.New("aiops: model endpoint not configured")

const (
	maxRounds      = 8
	maxToolResult  = 24 << 10
	maxQuestionLen = 4000
)

// ChatConfig selects the model endpoint.
type ChatConfig struct {
	BaseURL string // e.g. https://api.openai.com/v1; /chat/completions is appended
	APIKey  string // sent as a bearer token; empty for local servers that need none
	Model   string
	HTTP    option.HTTPClient // tests only
}

// ChatConfigFromEnv reads EDGE_CP_AI_BASE_URL, EDGE_CP_AI_API_KEY and EDGE_CP_AI_MODEL. It
// returns nil unless a base URL and a model are both set.
func ChatConfigFromEnv() (*ChatConfig, error) {
	base := strings.TrimRight(strings.TrimSpace(os.Getenv("EDGE_CP_AI_BASE_URL")), "/")
	model := strings.TrimSpace(os.Getenv("EDGE_CP_AI_MODEL"))
	if base == "" || model == "" {
		return nil, nil
	}
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, fmt.Errorf("EDGE_CP_AI_BASE_URL must be an http(s) URL")
	}
	return &ChatConfig{BaseURL: base, APIKey: os.Getenv("EDGE_CP_AI_API_KEY"), Model: model}, nil
}

// Step records one tool call the model made while answering.
type Step struct {
	Tool  string          `json:"tool"`
	Args  json.RawMessage `json:"args"`
	Error string          `json:"error,omitempty"`
	// Output is returned for action tools only (e.g. the drafted change-set), so the console
	// can link to what the model did; read-only results stay server-side.
	Output any `json:"output,omitempty"`
}

// Answer is the model's reply plus the tool calls that produced it.
type Answer struct {
	Answer string `json:"answer"`
	Steps  []Step `json:"steps"`
	Model  string `json:"model"`
}

const systemPromptBase = `你是这套 BGP 骨干网与 CDN 边缘节点的运维助手。只用提供的工具获取事实，不要编造节点、链路或数值；` +
	`工具没有给出的信息就直说不知道。回答使用用户提问的语言，先给结论，再列依据（引用节点名和观测值），简洁、可执行。`

const systemPromptReadOnly = systemPromptBase + `你只有只读权限：如果需要改动，说明应当提交什么变更（动作、目标、理由），由运维人员在控制台里走变更流程。`

const systemPromptPropose = systemPromptBase + `你只能通过只读工具查看状态，并可在用户要求改动或确有必要修复时调用 propose_change 起草并生成变更计划（不会执行任何生效动作）；` +
	`调用后说明计划影响的节点和警告，并提醒用户在「变更记录」里审核。`

func (cfg *ChatConfig) client() openai.Client {
	opts := []option.RequestOption{option.WithBaseURL(cfg.BaseURL + "/"), option.WithMaxRetries(2), option.WithRequestTimeout(120 * time.Second)}
	// Local servers (vLLM, Ollama) take no key; the SDK would otherwise fall back to OPENAI_API_KEY.
	opts = append(opts, option.WithAPIKey(cfg.APIKey))
	if cfg.HTTP != nil {
		opts = append(opts, option.WithHTTPClient(cfg.HTTP))
	}
	return openai.NewClient(opts...)
}

// Ask answers an operator's question by letting the model call the read-only tools plus any
// action tools the caller passes for this request.
func (r *Registry) Ask(ctx context.Context, cfg *ChatConfig, question string, actions ...*Tool) (*Answer, error) {
	if cfg == nil {
		return nil, ErrNotConfigured
	}
	question = strings.TrimSpace(question)
	if question == "" || len([]rune(question)) > maxQuestionLen {
		return nil, fmt.Errorf("问题为空或过长")
	}
	var tools []openai.ChatCompletionToolUnionParam
	byName := map[string]*Tool{}
	for _, t := range actions {
		byName[t.Name] = t
	}
	advertised := append(r.Schemas(), derefTools(actions)...)
	for _, t := range advertised {
		if !t.ReadOnly && byName[t.Name] == nil {
			continue
		}
		var params shared.FunctionParameters
		if err := json.Unmarshal(t.InputSchema, &params); err != nil {
			return nil, fmt.Errorf("tool %s: bad schema: %w", t.Name, err)
		}
		tools = append(tools, openai.ChatCompletionFunctionTool(shared.FunctionDefinitionParam{
			Name: t.Name, Description: openai.String(t.Description), Parameters: params,
		}))
	}
	client := cfg.client()
	prompt := systemPromptReadOnly
	if len(actions) > 0 {
		prompt = systemPromptPropose
	}
	msgs := []openai.ChatCompletionMessageParamUnion{
		openai.SystemMessage(prompt + "\n当前时间: " + time.Now().UTC().Format(time.RFC3339)),
		openai.UserMessage(question),
	}
	ans := &Answer{Steps: []Step{}, Model: cfg.Model}
	for round := 0; round < maxRounds; round++ {
		resp, err := client.Chat.Completions.New(ctx, openai.ChatCompletionNewParams{
			Model:      cfg.Model,
			Messages:   msgs,
			Tools:      tools,
			ToolChoice: openai.ChatCompletionToolChoiceOptionUnionParam{OfAuto: openai.String("auto")},
		})
		if err != nil {
			return nil, modelError(err)
		}
		if len(resp.Choices) == 0 {
			return nil, fmt.Errorf("模型没有返回结果")
		}
		choice := resp.Choices[0]
		m := choice.Message
		if len(m.ToolCalls) == 0 {
			ans.Answer = strings.TrimSpace(m.Content)
			if ans.Answer == "" && m.Refusal != "" {
				ans.Answer = m.Refusal
			}
			if ans.Answer == "" {
				return nil, fmt.Errorf("模型没有给出回答（%s）", choice.FinishReason)
			}
			return ans, nil
		}
		msgs = append(msgs, m.ToParam())
		for _, c := range m.ToolCalls {
			name, rawArgs := c.Function.Name, strings.TrimSpace(c.Function.Arguments)
			if rawArgs == "" {
				rawArgs = "{}"
			}
			step := Step{Tool: name, Args: json.RawMessage(rawArgs)}
			var content string
			switch {
			case c.Type != "" && c.Type != "function":
				step.Args, step.Error = json.RawMessage("null"), "不支持的工具类型"
				content = `{"error":"unsupported tool type"}`
			case !json.Valid([]byte(rawArgs)):
				step.Args, step.Error = json.RawMessage("null"), "参数不是合法 JSON"
				content = `{"error":"arguments are not valid JSON"}`
			default:
				var out any
				var err error
				action := byName[name]
				if action != nil {
					out, err = action.invoke(json.RawMessage(rawArgs))
				} else {
					out, err = r.Invoke(name, json.RawMessage(rawArgs))
				}
				if err != nil {
					step.Error = err.Error()
					content = mustJSON(map[string]string{"error": err.Error()})
				} else {
					content = redactedJSON(out)
					if action != nil {
						step.Output = out
					}
				}
			}
			ans.Steps = append(ans.Steps, step)
			msgs = append(msgs, openai.ToolMessage(content, c.ID))
		}
	}
	return nil, fmt.Errorf("模型在 %d 轮工具调用内没有给出回答", maxRounds)
}

func derefTools(ts []*Tool) []Tool {
	out := make([]Tool, 0, len(ts))
	for _, t := range ts {
		out = append(out, *t)
	}
	return out
}

// modelError turns SDK errors into messages safe to show an operator (never the request).
func modelError(err error) error {
	var apiErr *openai.Error
	if errors.As(err, &apiErr) {
		msg := apiErr.Message
		if msg == "" {
			msg = http.StatusText(apiErr.StatusCode)
		}
		if r := []rune(msg); len(r) > 300 {
			msg = string(r[:300])
		}
		return fmt.Errorf("模型服务返回错误 (%d): %s", apiErr.StatusCode, msg)
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return fmt.Errorf("模型服务响应超时")
	}
	return fmt.Errorf("无法连接模型服务")
}

// redactedJSON encodes a tool result with secret-named fields masked and caps its size.
func redactedJSON(v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		return mustJSON(map[string]string{"error": "result not encodable"})
	}
	var generic any
	if json.Unmarshal(raw, &generic) == nil {
		if again, err := json.Marshal(bgp.Redact(generic)); err == nil {
			raw = again
		}
	}
	if len(raw) > maxToolResult {
		// Cut on a rune boundary so the model never sees a split UTF-8 sequence.
		cut := maxToolResult
		for cut > 0 && !utf8.RuneStart(raw[cut]) {
			cut--
		}
		return mustJSON(map[string]any{"truncated": true, "partial": string(raw[:cut])})
	}
	return string(raw)
}

func mustJSON(v any) string {
	raw, _ := json.Marshal(v)
	return string(raw)
}
