package main

import (
	"fmt"
	"strings"
)

const (
	maxFieldLen       = 500
	maxIndicators     = 20
	maxTechniques     = 15
	maxRecommendation = 600
	maxExplanation    = 1200
)

var (
	validRiskLevels = map[string]bool{
		"SAFE": true, "LOW": true, "MEDIUM": true, "HIGH": true, "CRITICAL": true,
	}
	validProbLevels = map[string]bool{
		"Low": true, "Medium": true, "High": true, "Very High": true,
	}
	validSocial = map[string]bool{
		"None": true, "Low": true, "Medium": true, "High": true,
	}
	validSeverity = map[string]bool{
		"low": true, "medium": true, "high": true,
	}
)

type Indicator struct {
	Text     string `json:"text"`
	Severity string `json:"severity"`
}

type Technique struct {
	Name     string `json:"name"`
	Severity string `json:"severity"`
}

type AnalysisResult struct {
	RiskScore            int         `json:"risk_score"`
	Confidence           int         `json:"confidence"`
	RiskLevel            string      `json:"risk_level"`
	PhishingProbability  string      `json:"phishing_probability"`
	MalwareRisk          string      `json:"malware_risk"`
	SocialEngineering    string      `json:"social_engineering"`
	ThreatIndicators     []Indicator `json:"threat_indicators"`
	SafeSignals          []Indicator `json:"safe_signals"`
	DetectedTechniques   []Technique `json:"detected_techniques"`
	Recommendation       string      `json:"recommendation"`
	Explanation          string      `json:"explanation"`
}

func clampScore(n int) int {
	if n < 0 {
		return 0
	}
	if n > 100 {
		return 100
	}
	return n
}

func truncate(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	return s[:max]
}

func riskLevelFromScore(score int) string {
	switch {
	case score >= 90:
		return "CRITICAL"
	case score >= 70:
		return "HIGH"
	case score >= 40:
		return "MEDIUM"
	case score >= 20:
		return "LOW"
	default:
		return "SAFE"
	}
}

func sanitizeIndicator(in Indicator, defaultSeverity string) (Indicator, bool) {
	text := truncate(in.Text, maxFieldLen)
	if text == "" {
		return Indicator{}, false
	}
	sev := strings.ToLower(strings.TrimSpace(in.Severity))
	if !validSeverity[sev] {
		sev = defaultSeverity
	}
	return Indicator{Text: text, Severity: sev}, true
}

func sanitizeTechnique(in Technique) (Technique, bool) {
	name := truncate(in.Name, maxFieldLen)
	if name == "" {
		return Technique{}, false
	}
	sev := strings.ToLower(strings.TrimSpace(in.Severity))
	if !validSeverity[sev] {
		sev = "medium"
	}
	return Technique{Name: name, Severity: sev}, true
}

func ValidateAndSanitize(raw map[string]interface{}) (AnalysisResult, error) {
	out := AnalysisResult{
		ThreatIndicators:   []Indicator{},
		SafeSignals:        []Indicator{},
		DetectedTechniques: []Technique{},
	}

	score, err := numField(raw, "risk_score")
	if err != nil {
		return out, fmt.Errorf("invalid risk_score: %w", err)
	}
	conf, err := numField(raw, "confidence")
	if err != nil {
		return out, fmt.Errorf("invalid confidence: %w", err)
	}
	out.RiskScore = clampScore(score)
	out.Confidence = clampScore(conf)

	level, _ := strField(raw, "risk_level")
	level = strings.ToUpper(strings.TrimSpace(level))
	if !validRiskLevels[level] {
		level = riskLevelFromScore(out.RiskScore)
	}
	out.RiskLevel = level

	out.PhishingProbability = enumField(raw, "phishing_probability", validProbLevels, "Medium")
	out.MalwareRisk = enumField(raw, "malware_risk", validProbLevels, "Medium")
	out.SocialEngineering = enumField(raw, "social_engineering", validSocial, "Low")

	out.ThreatIndicators = indicatorArray(raw, "threat_indicators", maxIndicators, "medium")
	out.SafeSignals = safeSignalArray(raw, "safe_signals", maxIndicators)
	out.DetectedTechniques = techniqueArray(raw, "detected_techniques", maxTechniques)

	rec, _ := strField(raw, "recommendation")
	out.Recommendation = truncate(rec, maxRecommendation)
	if out.Recommendation == "" {
		out.Recommendation = "Treat this link or message with caution until you can verify it through an official channel."
	}

	exp, _ := strField(raw, "explanation")
	out.Explanation = truncate(exp, maxExplanation)
	if out.Explanation == "" {
		return out, fmt.Errorf("missing explanation")
	}

	// Align level with score if model contradicted itself
	expected := riskLevelFromScore(out.RiskScore)
	if levelRank(out.RiskLevel) < levelRank(expected) {
		out.RiskLevel = expected
	}

	return out, nil
}

func levelRank(level string) int {
	switch level {
	case "CRITICAL":
		return 5
	case "HIGH":
		return 4
	case "MEDIUM":
		return 3
	case "LOW":
		return 2
	case "SAFE":
		return 1
	default:
		return 0
	}
}

func numField(m map[string]interface{}, key string) (int, error) {
	v, ok := m[key]
	if !ok {
		return 0, fmt.Errorf("missing %s", key)
	}
	switch n := v.(type) {
	case float64:
		return int(n), nil
	case int:
		return n, nil
	default:
		return 0, fmt.Errorf("expected number")
	}
}

func strField(m map[string]interface{}, key string) (string, bool) {
	v, ok := m[key]
	if !ok {
		return "", false
	}
	s, ok := v.(string)
	return s, ok
}

func enumField(m map[string]interface{}, key string, allowed map[string]bool, fallback string) string {
	s, ok := strField(m, key)
	if !ok || !allowed[s] {
		return fallback
	}
	return s
}

func indicatorArray(m map[string]interface{}, key string, max int, defaultSev string) []Indicator {
	raw, ok := m[key].([]interface{})
	if !ok {
		return []Indicator{}
	}
	out := make([]Indicator, 0, len(raw))
	for _, item := range raw {
		if len(out) >= max {
			break
		}
		obj, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		text, _ := strField(obj, "text")
		sev, _ := strField(obj, "severity")
		ind, ok := sanitizeIndicator(Indicator{Text: text, Severity: sev}, defaultSev)
		if ok {
			out = append(out, ind)
		}
	}
	return out
}

func safeSignalArray(m map[string]interface{}, key string, max int) []Indicator {
	raw, ok := m[key].([]interface{})
	if !ok {
		return []Indicator{}
	}
	out := make([]Indicator, 0, len(raw))
	for _, item := range raw {
		if len(out) >= max {
			break
		}
		obj, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		text, _ := strField(obj, "text")
		ind, ok := sanitizeIndicator(Indicator{Text: text, Severity: "low"}, "low")
		if ok {
			out = append(out, ind)
		}
	}
	return out
}

func techniqueArray(m map[string]interface{}, key string, max int) []Technique {
	raw, ok := m[key].([]interface{})
	if !ok {
		return []Technique{}
	}
	out := make([]Technique, 0, len(raw))
	for _, item := range raw {
		if len(out) >= max {
			break
		}
		obj, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		name, _ := strField(obj, "name")
		sev, _ := strField(obj, "severity")
		t, ok := sanitizeTechnique(Technique{Name: name, Severity: sev})
		if ok {
			out = append(out, t)
		}
	}
	return out
}

func mergeHeuristics(result AnalysisResult, signals []Indicator, floor int) AnalysisResult {
	floor = clampScore(floor)
	if floor > result.RiskScore {
		result.RiskScore = floor
		result.RiskLevel = riskLevelFromScore(floor)
	}

	seen := make(map[string]bool)
	for _, ind := range result.ThreatIndicators {
		seen[strings.ToLower(ind.Text)] = true
	}
	for _, sig := range signals {
		key := strings.ToLower(sig.Text)
		if seen[key] {
			continue
		}
		seen[key] = true
		if len(result.ThreatIndicators) < maxIndicators {
			result.ThreatIndicators = append(result.ThreatIndicators, sig)
		}
	}
	return result
}
