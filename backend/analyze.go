package main

import (
	"encoding/json"
	"net/http"
	"strings"
)

const maxRequestBodyBytes = 12 << 20 // room for base64 image + JSON

type analyzeRequest struct {
	Type      string `json:"type"`
	Input     string `json:"input"`
	HasImage  bool   `json:"has_image"`  // legacy flag from older clients
	ImageData string `json:"image_data"` // data:image/...;base64,...
}

type analyzeResponse struct {
	Result            AnalysisResult `json:"result"`
	HeuristicApplied  bool           `json:"heuristic_applied"`
	ScreenshotAnalyzed bool          `json:"screenshot_analyzed"`
}

func handleAnalyze(w http.ResponseWriter, r *http.Request, limiter *rateLimiter) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if !limiter.allow(r) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{
			"error": "Rate limit exceeded. Please wait a moment and try again.",
		})
		return
	}

	var req analyzeRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRequestBodyBytes))
	if err := dec.Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid request body (or payload too large)"})
		return
	}

	scanType := strings.ToLower(strings.TrimSpace(req.Type))
	input := strings.TrimSpace(req.Input)

	if scanType != "url" && scanType != "text" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "type must be url or text"})
		return
	}

	imageDataURL := strings.TrimSpace(req.ImageData)
	screenshotAnalyzed := false

	if imageDataURL != "" {
		if scanType != "text" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "images are only supported for text/message scans"})
			return
		}
		normalized, err := validateImageDataURL(imageDataURL)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		imageDataURL = normalized
		screenshotAnalyzed = true
	}

	if input == "" && imageDataURL == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "provide message text and/or a screenshot"})
		return
	}
	if scanType == "url" && input == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "input is required for URL scans"})
		return
	}
	if len(input) > maxInputBytes {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "input exceeds maximum length"})
		return
	}

	heuristics := runHeuristics(scanType, input)

	var raw map[string]interface{}
	var err error
	if screenshotAnalyzed {
		raw, err = callGeminiScreenshot(input, imageDataURL)
	} else {
		raw, err = callCohere(scanType, input)
	}
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}

	validated, err := ValidateAndSanitize(raw)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "Model returned invalid analysis: " + err.Error()})
		return
	}

	if screenshotAnalyzed {
		extra := heuristicsFromAnalysis(input, validated)
		heuristics.Signals = append(heuristics.Signals, extra.Signals...)
		if extra.RiskFloor > heuristics.RiskFloor {
			heuristics.RiskFloor = extra.RiskFloor
		}
	}

	merged := mergeHeuristics(validated, heuristics.Signals, heuristics.RiskFloor)

	writeJSON(w, http.StatusOK, analyzeResponse{
		Result:             merged,
		HeuristicApplied:   len(heuristics.Signals) > 0 || heuristics.RiskFloor > 0,
		ScreenshotAnalyzed: screenshotAnalyzed,
	})
}

// heuristicsFromAnalysis runs rule checks on model output text (URLs, urgency, etc.).
func heuristicsFromAnalysis(userInput string, result AnalysisResult) HeuristicOutcome {
	var b strings.Builder
	b.WriteString(userInput)
	b.WriteString(" ")
	b.WriteString(result.Explanation)
	b.WriteString(" ")
	b.WriteString(result.Recommendation)
	for _, ind := range result.ThreatIndicators {
		b.WriteString(" ")
		b.WriteString(ind.Text)
	}
	return analyzeText(b.String())
}

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
