package main

import (
	"net"
	"net/url"
	"regexp"
	"strings"
)

const maxInputBytes = 8000

var (
	urlInTextRe = regexp.MustCompile(`https?://[^\s<>"']+`)
	ipHostRe    = regexp.MustCompile(`^\d{1,3}(\.\d{1,3}){3}$`)

	suspiciousTLDs = map[string]bool{
		"zip": true, "mov": true, "xyz": true, "top": true, "cam": true,
		"loan": true, "work": true, "click": true, "link": true, "gq": true,
	}

	suspiciousPathWords = []string{
		"login", "signin", "sign-in", "verify", "secure", "account", "update",
		"confirm", "password", "banking", "wallet", "credential", "reset",
	}

	urgencyWords = []string{
		"urgent", "immediately", "act now", "suspended", "locked", "expire",
		"within 24 hours", "verify now", "click here", "limited time",
	}

	credentialPhrases = []string{
		"enter your password", "confirm your identity", "ssn", "social security",
		"credit card", "bank account", "otp", "verification code",
	}

	urlShorteners = map[string]bool{
		"bit.ly": true, "t.co": true, "tinyurl.com": true, "goo.gl": true,
		"ow.ly": true, "is.gd": true, "buff.ly": true, "rebrand.ly": true,
	}

	blocklistedHosts = map[string]bool{
		"evil.com": true, "phishing-test.example": true,
	}
)

type HeuristicOutcome struct {
	Signals  []Indicator
	RiskFloor int
}

func runHeuristics(scanType, input string) HeuristicOutcome {
	input = strings.TrimSpace(input)
	if len(input) > maxInputBytes {
		input = input[:maxInputBytes]
	}

	switch scanType {
	case "url":
		return analyzeURLString(input)
	case "text":
		return analyzeText(input)
	default:
		return HeuristicOutcome{}
	}
}

func analyzeURLString(raw string) HeuristicOutcome {
	out := HeuristicOutcome{RiskFloor: 0}

	if strings.Contains(raw, "@") {
		out.add("URL contains '@' (possible credential-phishing pattern)", "high", 35)
	}

	if len(raw) > 2000 {
		out.add("Unusually long URL", "medium", 15)
	}

	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		// Try adding scheme for bare domains
		if p2, err2 := url.Parse("https://" + raw); err2 == nil && p2.Host != "" {
			parsed = p2
		} else {
			out.add("Malformed or unparseable URL", "medium", 25)
			return out
		}
	}

	host := strings.ToLower(parsed.Hostname())
	path := strings.ToLower(parsed.Path)

	if blocklistedHosts[host] {
		out.add("Domain matches internal blocklist", "high", 95)
	}

	if parsed.Scheme == "http" {
		out.add("Uses HTTP (no TLS encryption)", "medium", 20)
	}

	if ipHostRe.MatchString(host) || net.ParseIP(host) != nil {
		out.add("Host is an IP address instead of a domain name", "high", 30)
	}

	if strings.HasPrefix(host, "xn--") || strings.Contains(host, "xn--") {
		out.add("Punycode/homograph domain detected (xn--)", "high", 25)
	}

	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		out.add("Excessive subdomains", "medium", 15)
	}

	if tld := parts[len(parts)-1]; suspiciousTLDs[tld] {
		out.add("High-risk top-level domain (."+tld+")", "medium", 20)
	}

	if urlShorteners[host] {
		out.add("Known URL shortener (hides final destination)", "medium", 15)
	}

	for _, word := range suspiciousPathWords {
		if strings.Contains(path, word) {
			out.add("Suspicious path keyword: "+word, "medium", 10)
			break
		}
	}

	return out
}

func analyzeText(text string) HeuristicOutcome {
	out := HeuristicOutcome{RiskFloor: 0}
	lower := strings.ToLower(text)

	for _, w := range urgencyWords {
		if strings.Contains(lower, w) {
			out.add("Urgency/pressure language detected", "medium", 15)
			break
		}
	}

	for _, p := range credentialPhrases {
		if strings.Contains(lower, p) {
			out.add("Requests sensitive credentials or financial data", "high", 30)
			break
		}
	}

	for _, match := range urlInTextRe.FindAllString(text, 5) {
		nested := analyzeURLString(strings.TrimRight(match, ".,);]"))
		for _, sig := range nested.Signals {
			out.add("[Embedded URL] "+sig.Text, sig.Severity, 0)
		}
		if nested.RiskFloor > out.RiskFloor {
			out.RiskFloor = nested.RiskFloor
		}
	}

	return out
}

func (h *HeuristicOutcome) add(text, severity string, floorBump int) {
	h.Signals = append(h.Signals, Indicator{Text: text, Severity: severity})
	if floorBump > h.RiskFloor {
		h.RiskFloor = floorBump
	}
	if len(h.Signals) > maxIndicators {
		h.Signals = h.Signals[:maxIndicators]
	}
}
