package main

import (
	"encoding/base64"
	"fmt"
	"strings"
)

const maxImageBytes = 5 * 1024 * 1024 // 5 MB decoded (Gemini inline limit)

var allowedImageMIME = map[string]bool{
	"image/png":  true,
	"image/jpeg": true,
	"image/jpg":  true,
	"image/webp": true,
	"image/gif":  true,
}

// validateImageDataURL checks format, MIME, magic bytes, and size; returns normalized data URL.
func validateImageDataURL(dataURL string) (string, error) {
	dataURL = strings.TrimSpace(dataURL)
	if dataURL == "" {
		return "", fmt.Errorf("empty image data")
	}

	const prefix = "data:"
	if !strings.HasPrefix(dataURL, prefix) {
		return "", fmt.Errorf("image must be a data URL (data:image/...;base64,...)")
	}

	rest := dataURL[len(prefix):]
	semi := strings.Index(rest, ";")
	comma := strings.Index(rest, ",")
	if semi < 0 || comma < 0 || comma < semi {
		return "", fmt.Errorf("invalid image data URL format")
	}

	mime := strings.ToLower(rest[:semi])
	if !allowedImageMIME[mime] {
		return "", fmt.Errorf("unsupported image type (use PNG, JPEG, WEBP, or GIF)")
	}

	encoding := strings.ToLower(rest[semi+1 : comma])
	if encoding != "base64" {
		return "", fmt.Errorf("image must be base64-encoded")
	}

	rawB64 := rest[comma+1:]
	rawB64 = strings.ReplaceAll(rawB64, "\n", "")
	rawB64 = strings.ReplaceAll(rawB64, "\r", "")
	rawB64 = strings.ReplaceAll(rawB64, " ", "")

	decoded, err := base64.StdEncoding.DecodeString(rawB64)
	if err != nil {
		return "", fmt.Errorf("invalid base64 image data")
	}
	if len(decoded) == 0 {
		return "", fmt.Errorf("empty image file")
	}
	if len(decoded) > maxImageBytes {
		return "", fmt.Errorf("image exceeds 5 MB limit")
	}
	if !imageMagicMatches(mime, decoded) {
		return "", fmt.Errorf("image content does not match declared type")
	}

	normalized := fmt.Sprintf("data:%s;base64,%s", mime, base64.StdEncoding.EncodeToString(decoded))
	return normalized, nil
}

// imageInlineFromDataURL returns MIME type and raw base64 (no data-URL prefix) for Gemini inline_data.
func imageInlineFromDataURL(dataURL string) (mimeType, rawBase64 string, err error) {
	normalized, err := validateImageDataURL(dataURL)
	if err != nil {
		return "", "", err
	}

	rest := normalized[len("data:"):]
	semi := strings.Index(rest, ";")
	comma := strings.Index(rest, ",")
	mimeType = rest[:semi]
	rawBase64 = rest[comma+1:]
	return mimeType, rawBase64, nil
}

func imageMagicMatches(mime string, data []byte) bool {
	if len(data) < 12 {
		return false
	}
	switch mime {
	case "image/png":
		return len(data) >= 8 && data[0] == 0x89 && data[1] == 0x50 && data[2] == 0x4E && data[3] == 0x47
	case "image/jpeg", "image/jpg":
		return data[0] == 0xFF && data[1] == 0xD8 && data[2] == 0xFF
	case "image/gif":
		return (len(data) >= 6 && string(data[:6]) == "GIF87a") ||
			(len(data) >= 6 && string(data[:6]) == "GIF89a")
	case "image/webp":
		return string(data[:4]) == "RIFF" && len(data) >= 12 && string(data[8:12]) == "WEBP"
	default:
		return false
	}
}
