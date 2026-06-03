package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

const cohereTextModel = "command-r-plus-08-2024"

type cohereChatRequest struct {
	Model    string          `json:"model"`
	Messages []cohereMessage `json:"messages"`
}

type cohereMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type cohereChatResponse struct {
	Message *struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
	} `json:"message"`
	Text string `json:"text"`
}

// callCohere runs text and URL analysis (screenshots use Gemini).
func callCohere(scanType, input string) (map[string]interface{}, error) {
	apiKey := os.Getenv("COHERE_API_KEY")
	if apiKey == "" {
		return nil, fmt.Errorf("cohere API key not configured on server")
	}

	userPrompt := buildUserPrompt(scanType, input, false)

	body, err := json.Marshal(cohereChatRequest{
		Model: cohereTextModel,
		Messages: []cohereMessage{
			{Role: "system", Content: strings.TrimSpace(systemPrompt)},
			{Role: "user", Content: userPrompt},
		},
	})
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequest(http.MethodPost, "https://api.cohere.com/v2/chat", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("X-Client-Name", "url-intelligence-backend")

	client := &http.Client{Timeout: 60 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("cohere request failed: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, err
	}

	if resp.StatusCode != http.StatusOK {
		var errObj struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(respBody, &errObj)
		msg := errObj.Message
		if msg == "" {
			msg = string(respBody)
		}
		return nil, fmt.Errorf("cohere API error %d: %s", resp.StatusCode, msg)
	}

	var parsed cohereChatResponse
	if err := json.Unmarshal(respBody, &parsed); err != nil {
		return nil, err
	}

	raw := ""
	if parsed.Message != nil {
		for _, block := range parsed.Message.Content {
			if block.Type == "text" && block.Text != "" {
				raw = block.Text
				break
			}
		}
	}
	if raw == "" {
		raw = parsed.Text
	}
	if raw == "" {
		return nil, fmt.Errorf("empty response from cohere")
	}

	return parseModelJSON(raw)
}
