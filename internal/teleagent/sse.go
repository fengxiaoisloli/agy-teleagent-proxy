package teleagent

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
)

type chatCompletionChunk struct {
	ID      string `json:"id"`
	Model   string `json:"model"`
	Created int64  `json:"created"`
	Choices []struct {
		Index        int    `json:"index"`
		FinishReason string `json:"finish_reason"`
		Delta        struct {
			Role             string     `json:"role"`
			Content          string     `json:"content"`
			ReasoningContent string     `json:"reasoning_content"`
			ToolCalls        []ToolCall `json:"tool_calls"`
		} `json:"delta"`
		Message *struct {
			Role             string     `json:"role"`
			Content          string     `json:"content"`
			ReasoningContent string     `json:"reasoning_content"`
			ToolCalls        []ToolCall `json:"tool_calls"`
		} `json:"message"`
	} `json:"choices"`
	Usage *Usage `json:"usage"`
}

type chatCompletionResponse struct {
	ID      string `json:"id"`
	Model   string `json:"model"`
	Created int64  `json:"created"`
	Choices []struct {
		Index        int    `json:"index"`
		FinishReason string `json:"finish_reason"`
		Message      struct {
			Role             string     `json:"role"`
			Content          string     `json:"content"`
			ReasoningContent string     `json:"reasoning_content"`
			ToolCalls        []ToolCall `json:"tool_calls"`
		} `json:"message"`
	} `json:"choices"`
	Usage *Usage `json:"usage"`
}

// parseSSEChatStream reads an OpenAI-compatible SSE stream using bufio.Reader (no 64 KiB line limit)
// and aggregates content, reasoning_content, fragmented tool_calls, finish_reason, and usage.
func parseSSEChatStream(r io.Reader, onDelta func(StreamDelta)) (*ChatCompletionResult, *rawErrorEnvelope, error) {
	reader := bufio.NewReaderSize(r, 32*1024)

	var (
		res             ChatCompletionResult
		contentBuf      strings.Builder
		reasoningBuf    strings.Builder
		toolCallMap     = make(map[int]*toolCallAccumulator)
		nextFallbackIdx int
		dataLines       []string
		sawDone         bool
	)

	flushEvent := func() (done bool, env *rawErrorEnvelope, err error) {
		if len(dataLines) == 0 {
			return false, nil, nil
		}
		payload := strings.TrimSpace(strings.Join(dataLines, "\n"))
		dataLines = dataLines[:0]
		if payload == "" {
			return false, nil, nil
		}
		if payload == "[DONE]" {
			return true, nil, nil
		}

		// Detect embedded gateway/OpenAI error envelopes inside SSE data frames.
		if errEnv := detectErrorEnvelope([]byte(payload)); errEnv != nil {
			return false, errEnv, nil
		}

		var chunk chatCompletionChunk
		if unmarshalErr := json.Unmarshal([]byte(payload), &chunk); unmarshalErr != nil {
			return false, nil, fmt.Errorf("teleagent: parse sse chunk: %w", unmarshalErr)
		}

		if chunk.ID != "" {
			res.ID = chunk.ID
		}
		if chunk.Model != "" {
			res.Model = chunk.Model
		}
		if chunk.Created != 0 {
			res.Created = chunk.Created
		}
		if chunk.Usage != nil {
			u := *chunk.Usage
			res.Usage = &u
		}

		for _, ch := range chunk.Choices {
			if ch.Index != 0 && len(chunk.Choices) > 1 {
				continue
			}
			if ch.FinishReason != "" {
				res.FinishReason = ch.FinishReason
			}
			deltaContent := ch.Delta.Content
			deltaReasoning := ch.Delta.ReasoningContent
			if deltaContent == "" && deltaReasoning == "" && ch.Message != nil {
				deltaContent = ch.Message.Content
				deltaReasoning = ch.Message.ReasoningContent
			}

			if deltaContent != "" {
				contentBuf.WriteString(deltaContent)
			}
			if deltaReasoning != "" {
				reasoningBuf.WriteString(deltaReasoning)
			}
			if onDelta != nil && (deltaContent != "" || deltaReasoning != "") {
				onDelta(StreamDelta{
					Content:          deltaContent,
					ReasoningContent: deltaReasoning,
				})
			}

			toolCalls := ch.Delta.ToolCalls
			if len(toolCalls) == 0 && ch.Message != nil {
				toolCalls = ch.Message.ToolCalls
			}
			for _, tc := range toolCalls {
				idx := nextFallbackIdx
				if tc.Index != nil {
					idx = *tc.Index
				} else {
					nextFallbackIdx++
				}
				acc, ok := toolCallMap[idx]
				if !ok {
					acc = &toolCallAccumulator{index: idx}
					toolCallMap[idx] = acc
				}
				if tc.ID != "" {
					acc.id = tc.ID
				}
				if tc.Type != "" {
					acc.typ = tc.Type
				}
				if tc.Function.Name != "" {
					acc.name.WriteString(tc.Function.Name)
				}
				if tc.Function.Arguments != "" {
					acc.args.WriteString(tc.Function.Arguments)
				}
			}
		}
		return false, nil, nil
	}

	for {
		line, readErr := reader.ReadString('\n')
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return nil, nil, fmt.Errorf("teleagent: read sse stream: %w", readErr)
		}

		trimmed := strings.TrimRight(line, "\r\n")
		switch {
		case trimmed == "":
			done, errEnv, err := flushEvent()
			if errEnv != nil {
				return nil, errEnv, nil
			}
			if err != nil {
				return nil, nil, err
			}
			if done {
				sawDone = true
				goto finish
			}
		case strings.HasPrefix(trimmed, ":"):
			// SSE comment / heartbeat line; ignore.
		case strings.HasPrefix(trimmed, "data:"):
			val := strings.TrimPrefix(trimmed, "data:")
			if strings.HasPrefix(val, " ") {
				val = val[1:]
			}
			dataLines = append(dataLines, val)
		}

		if errors.Is(readErr, io.EOF) {
			done, errEnv, err := flushEvent()
			if errEnv != nil {
				return nil, errEnv, nil
			}
			if err != nil {
				return nil, nil, err
			}
			if done {
				sawDone = true
			}
			break
		}
	}

finish:
	if !sawDone && strings.TrimSpace(res.FinishReason) == "" {
		return nil, nil, ErrIncompleteStream
	}
	res.Content = contentBuf.String()
	res.ReasoningContent = reasoningBuf.String()
	res.ToolCalls = finalizeToolCalls(toolCallMap)
	if err := validateToolCallsComplete(res.ToolCalls); err != nil {
		return nil, nil, err
	}
	return &res, nil, nil
}

func validateToolCallsComplete(calls []ToolCall) error {
	for i, tc := range calls {
		if strings.TrimSpace(tc.Function.Name) == "" {
			return fmt.Errorf("%w: tool call #%d is missing function name", ErrIncompleteStream, i)
		}
		args := strings.TrimSpace(tc.Function.Arguments)
		if args != "" && !json.Valid([]byte(args)) {
			return fmt.Errorf("%w: tool call %q has incomplete JSON arguments", ErrIncompleteStream, tc.Function.Name)
		}
	}
	return nil
}

type toolCallAccumulator struct {
	index int
	id    string
	typ   string
	name  strings.Builder
	args  strings.Builder
}

func finalizeToolCalls(m map[int]*toolCallAccumulator) []ToolCall {
	if len(m) == 0 {
		return nil
	}
	keys := make([]int, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Ints(keys)

	out := make([]ToolCall, 0, len(keys))
	for _, k := range keys {
		acc := m[k]
		idx := acc.index
		typ := acc.typ
		if typ == "" {
			typ = "function"
		}
		out = append(out, ToolCall{
			Index: &idx,
			ID:    acc.id,
			Type:  typ,
			Function: ToolCallFunction{
				Name:      acc.name.String(),
				Arguments: acc.args.String(),
			},
		})
	}
	return out
}

func parseNonStreamChatResponse(raw []byte) (*ChatCompletionResult, error) {
	var resp chatCompletionResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, fmt.Errorf("teleagent: parse chat completion response: %w", err)
	}
	res := &ChatCompletionResult{
		ID:      resp.ID,
		Model:   resp.Model,
		Created: resp.Created,
		Usage:   resp.Usage,
	}
	if len(resp.Choices) > 0 {
		ch := resp.Choices[0]
		res.FinishReason = ch.FinishReason
		res.Content = ch.Message.Content
		res.ReasoningContent = ch.Message.ReasoningContent
		res.ToolCalls = ch.Message.ToolCalls
	}
	return res, nil
}
