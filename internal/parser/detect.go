package parser

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"vpnyaml/internal/model"
)

// SupportedExtensions lists file extensions recognized during folder scans.
var SupportedExtensions = map[string]bool{
	".conf": true,
	".ovpn": true,
	".wg":   true,
	".awg":  true,
}

// ParseFile reads a VPN configuration file and converts it into one or more Proxy entries.
// If defaultName is empty, the base filename without extension is used.
func ParseFile(path string, defaultName string) ([]model.Proxy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	if defaultName == "" {
		base := filepath.Base(path)
		defaultName = strings.TrimSuffix(base, filepath.Ext(base))
	}
	return ParseBytes(data, defaultName, filepath.Dir(path), filepath.Ext(path))
}

// ParseBytes detects the configuration protocol and parses the payload into Proxy entries.
// baseDir is optional and used to resolve external OpenVPN certificate/key/auth paths.
func ParseBytes(data []byte, defaultName string, baseDir string, extHint string) ([]model.Proxy, error) {
	text := stripBOM(string(data))
	if strings.TrimSpace(text) == "" {
		return nil, fmt.Errorf("empty configuration")
	}

	proto, err := DetectProtocol(text, extHint)
	if err != nil {
		return nil, err
	}

	if defaultName == "" {
		defaultName = string(proto)
	}

	switch proto {
	case model.ProtocolWireGuard, model.ProtocolAmneziaWG:
		p, err := ParseWireGuard(text, defaultName)
		if err != nil {
			return nil, err
		}
		return []model.Proxy{p}, nil
	case model.ProtocolOpenVPN:
		return ParseOpenVPN(text, defaultName, baseDir)
	default:
		return nil, fmt.Errorf("unsupported protocol %q", proto)
	}
}

// DetectProtocol inspects the configuration contents (and optional extension hint)
// to distinguish OpenVPN, WireGuard, and AmneziaWG profiles.
func DetectProtocol(content string, extHint string) (model.Protocol, error) {
	hasInterface := false
	hasPeer := false
	hasAWG := false
	hasOVPN := false

	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}

		lower := strings.ToLower(line)
		switch lower {
		case "[interface]":
			hasInterface = true
			continue
		case "[peer]":
			hasPeer = true
			continue
		}

		if strings.HasPrefix(lower, "<ca>") ||
			strings.HasPrefix(lower, "<cert>") ||
			strings.HasPrefix(lower, "<key>") ||
			strings.HasPrefix(lower, "<tls-auth>") ||
			strings.HasPrefix(lower, "<tls-crypt>") ||
			strings.HasPrefix(lower, "<tls-crypt-v2>") {
			hasOVPN = true
			continue
		}

		if key, _, ok := strings.Cut(line, "="); ok && (hasInterface || hasPeer) {
			if isAmneziaWGKey(strings.TrimSpace(key)) {
				hasAWG = true
			}
		}

		fields := strings.Fields(lower)
		if len(fields) > 0 {
			switch fields[0] {
			case "remote", "client", "dev", "proto", "cipher", "data-ciphers", "auth-user-pass", "nobind", "persist-tun":
				hasOVPN = true
			}
		}
	}

	if hasInterface || hasPeer {
		if hasAWG {
			return model.ProtocolAmneziaWG, nil
		}
		return model.ProtocolWireGuard, nil
	}
	if hasOVPN || strings.EqualFold(extHint, ".ovpn") {
		return model.ProtocolOpenVPN, nil
	}

	return "", fmt.Errorf("unable to detect VPN config format (expected WireGuard, AmneziaWG, or OpenVPN)")
}

func stripBOM(s string) string {
	return strings.TrimPrefix(s, "\uFEFF")
}
