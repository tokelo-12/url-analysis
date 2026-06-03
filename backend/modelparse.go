package main

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

var jsonFenceRe = regexp.MustCompile("(?s)^```(?:json)?\\s*|\\s*```$")

func parseModelJSON(raw string) (map[string]interface{}, error) {
	raw = jsonFenceRe.ReplaceAllString(strings.TrimSpace(raw), "")
	raw = strings.Trim(raw, "`")
	if raw == "" {
		return nil, fmt.Errorf("empty model response")
	}

	var result map[string]interface{}
	if err := json.Unmarshal([]byte(raw), &result); err != nil {
		start := strings.Index(raw, "{")
		end := strings.LastIndex(raw, "}")
		if start >= 0 && end > start {
			if err2 := json.Unmarshal([]byte(raw[start:end+1]), &result); err2 != nil {
				return nil, fmt.Errorf("could not parse model JSON")
			}
		} else {
			return nil, fmt.Errorf("could not parse model JSON")
		}
	}
	return result, nil
}
