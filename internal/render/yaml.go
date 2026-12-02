package render

import (
	"fmt"
	"strconv"
	"strings"

	"vpnyaml/internal/model"
)

// FormatProxiesYAML serializes a slice of Proxy nodes as a YAML sequence indented by 2 spaces
// (suitable for placing directly beneath a top-level `proxies:` key).
func FormatProxiesYAML(proxies []model.Proxy) string {
	var b strings.Builder
	for i, p := range proxies {
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(FormatProxyItem(p, 2))
	}
	return strings.TrimRight(b.String(), "\n")
}

// FormatProxyItem serializes a single Proxy as a YAML list item (`- name: ...`)
// with baseIndent spaces before `- `.
func FormatProxyItem(p model.Proxy, baseIndent int) string {
	var b strings.Builder
	pad := strings.Repeat(" ", baseIndent)
	fieldPad := strings.Repeat(" ", baseIndent+2)

	writeKV := func(k, v string) {
		fmt.Fprintf(&b, "%s%s: %s\n", fieldPad, k, v)
	}

	fmt.Fprintf(&b, "%s- name: %s\n", pad, YAMLString(p.Name))
	writeKV("type", string(p.Type))

	switch p.Type {
	case model.ProxyTypeWireGuard:
		writeWireGuardFields(&b, p, fieldPad)
	case model.ProxyTypeOpenVPN:
		writeOpenVPNFields(&b, p, fieldPad)
	}

	return strings.TrimRight(b.String(), "\n")
}

func writeWireGuardFields(b *strings.Builder, p model.Proxy, pad string) {
	wg := p.WireGuard
	if wg == nil {
		return
	}

	writeKV := func(k, v string) {
		fmt.Fprintf(b, "%s%s: %s\n", pad, k, v)
	}

	if len(wg.Peers) == 0 {
		writeKV("server", YAMLString(p.Server))
		writeKV("port", strconv.Itoa(p.Port))
	}
	if wg.IP != "" {
		writeKV("ip", YAMLString(wg.IP))
	}
	if wg.IPv6 != "" {
		writeKV("ipv6", YAMLString(wg.IPv6))
	}
	writeKV("private-key", YAMLString(wg.PrivateKey))

	if len(wg.Peers) == 0 {
		writeKV("public-key", YAMLString(wg.PublicKey))
		if wg.PreSharedKey != "" {
			writeKV("pre-shared-key", YAMLString(wg.PreSharedKey))
		}
		if len(wg.AllowedIPs) > 0 {
			writeKV("allowed-ips", FormatInlineStringList(wg.AllowedIPs))
		}
		if wg.PersistentKeepalive > 0 {
			writeKV("persistent-keepalive", strconv.Itoa(wg.PersistentKeepalive))
		}
		if wg.Reserved != "" {
			writeKV("reserved", FormatReserved(wg.Reserved))
		}
	} else {
		fmt.Fprintf(b, "%speers:\n", pad)
		itemPad := pad + "  "
		subPad := pad + "    "
		for _, peer := range wg.Peers {
			fmt.Fprintf(b, "%s- server: %s\n", itemPad, YAMLString(peer.Server))
			fmt.Fprintf(b, "%sport: %d\n", subPad, peer.Port)
			fmt.Fprintf(b, "%spublic-key: %s\n", subPad, YAMLString(peer.PublicKey))
			if peer.PreSharedKey != "" {
				fmt.Fprintf(b, "%spre-shared-key: %s\n", subPad, YAMLString(peer.PreSharedKey))
			}
			if len(peer.AllowedIPs) > 0 {
				fmt.Fprintf(b, "%sallowed-ips: %s\n", subPad, FormatInlineStringList(peer.AllowedIPs))
			}
			if peer.PersistentKeepalive > 0 {
				fmt.Fprintf(b, "%spersistent-keepalive: %d\n", subPad, peer.PersistentKeepalive)
			}
			if peer.Reserved != "" {
				fmt.Fprintf(b, "%sreserved: %s\n", subPad, FormatReserved(peer.Reserved))
			}
		}
	}

	if p.UDP != nil {
		writeKV("udp", strconv.FormatBool(*p.UDP))
	}
	if p.MTU > 0 {
		writeKV("mtu", strconv.Itoa(p.MTU))
	}
	if p.RemoteDNSResolve {
		writeKV("remote-dns-resolve", "true")
	}
	if len(p.DNS) > 0 {
		writeKV("dns", FormatInlineStringList(p.DNS))
	}

	if wg.AmneziaWG != nil {
		writeAmneziaWGOption(b, wg.AmneziaWG, pad)
	}
}

func writeAmneziaWGOption(b *strings.Builder, awg *model.AmneziaWGOption, pad string) {
	fmt.Fprintf(b, "%samnezia-wg-option:\n", pad)
	subPad := pad + "  "
	writeKV := func(k, v string) {
		fmt.Fprintf(b, "%s%s: %s\n", subPad, k, v)
	}

	if awg.Version > 0 {
		writeKV("version", strconv.Itoa(awg.Version))
	}
	if awg.Jc != nil {
		writeKV("jc", strconv.Itoa(*awg.Jc))
	}
	if awg.Jmin != nil {
		writeKV("jmin", strconv.Itoa(*awg.Jmin))
	}
	if awg.Jmax != nil {
		writeKV("jmax", strconv.Itoa(*awg.Jmax))
	}
	if awg.S1 != nil {
		writeKV("s1", strconv.Itoa(*awg.S1))
	}
	if awg.S2 != nil {
		writeKV("s2", strconv.Itoa(*awg.S2))
	}
	if awg.S3 != nil {
		writeKV("s3", strconv.Itoa(*awg.S3))
	}
	if awg.S4 != nil {
		writeKV("s4", strconv.Itoa(*awg.S4))
	}
	if awg.H1 != "" {
		writeKV("h1", formatIntOrString(awg.H1))
	}
	if awg.H2 != "" {
		writeKV("h2", formatIntOrString(awg.H2))
	}
	if awg.H3 != "" {
		writeKV("h3", formatIntOrString(awg.H3))
	}
	if awg.H4 != "" {
		writeKV("h4", formatIntOrString(awg.H4))
	}
	if awg.I1 != "" {
		writeKV("i1", YAMLString(awg.I1))
	}
	if awg.I2 != "" {
		writeKV("i2", YAMLString(awg.I2))
	}
	if awg.I3 != "" {
		writeKV("i3", YAMLString(awg.I3))
	}
	if awg.I4 != "" {
		writeKV("i4", YAMLString(awg.I4))
	}
	if awg.I5 != "" {
		writeKV("i5", YAMLString(awg.I5))
	}
	if awg.HeaderProtectionKey != "" {
		writeKV("header-protection-key", YAMLString(awg.HeaderProtectionKey))
	}
	if awg.ContentPaddingAddition != "" {
		writeKV("content-padding-addition", formatIntOrString(awg.ContentPaddingAddition))
	}
	if awg.RekeyAfterTime != "" {
		writeKV("rekey-after-time", formatIntOrString(awg.RekeyAfterTime))
	}
	if awg.RekeyTimeout != "" {
		writeKV("rekey-timeout", formatIntOrString(awg.RekeyTimeout))
	}
	if awg.RejectAfterTime != "" {
		writeKV("reject-after-time", formatIntOrString(awg.RejectAfterTime))
	}
	if awg.KeepaliveTimeout != "" {
		writeKV("keepalive-timeout", formatIntOrString(awg.KeepaliveTimeout))
	}
	if awg.MaxHandshakeAttempts != "" {
		writeKV("max-handshake-attempts", formatIntOrString(awg.MaxHandshakeAttempts))
	}
	if awg.RandomTrailers != nil {
		writeKV("random-trailers", strconv.FormatBool(*awg.RandomTrailers))
	}
	if awg.DisableCookies != nil {
		writeKV("disable-cookies", strconv.FormatBool(*awg.DisableCookies))
	}
}

func writeOpenVPNFields(b *strings.Builder, p model.Proxy, pad string) {
	ov := p.OpenVPN
	if ov == nil {
		return
	}

	writeKV := func(k, v string) {
		fmt.Fprintf(b, "%s%s: %s\n", pad, k, v)
	}
	writeBlock := func(k, body string) {
		if body == "" {
			return
		}
		if !strings.Contains(body, "\n") {
			writeKV(k, YAMLString(body))
			return
		}
		fmt.Fprintf(b, "%s%s: |-\n", pad, k)
		blockPad := pad + "  "
		for _, line := range strings.Split(body, "\n") {
			if line == "" {
				b.WriteByte('\n')
			} else {
				fmt.Fprintf(b, "%s%s\n", blockPad, line)
			}
		}
	}

	writeKV("server", YAMLString(p.Server))
	writeKV("port", strconv.Itoa(p.Port))
	if ov.Proto != "" {
		writeKV("proto", ov.Proto)
	}
	if ov.Dev != "" {
		writeKV("dev", ov.Dev)
	}
	if ov.Username != "" {
		writeKV("username", YAMLString(ov.Username))
	}
	if ov.Password != "" {
		writeKV("password", YAMLString(ov.Password))
	}
	if ov.Cipher != "" {
		writeKV("cipher", YAMLString(ov.Cipher))
	}
	if len(ov.DataCiphers) > 0 {
		writeKV("data-ciphers", FormatInlineStringList(ov.DataCiphers))
	}
	if ov.DataCiphersFallback != "" {
		writeKV("data-ciphers-fallback", YAMLString(ov.DataCiphersFallback))
	}
	if ov.Auth != "" {
		writeKV("auth", YAMLString(ov.Auth))
	}
	if ov.CompLZO != "" {
		writeKV("comp-lzo", YAMLString(ov.CompLZO))
	}
	if ov.Ping > 0 {
		writeKV("ping", strconv.Itoa(ov.Ping))
	}
	if ov.PingRestart > 0 {
		writeKV("ping-restart", strconv.Itoa(ov.PingRestart))
	}
	if ov.TranWindow > 0 {
		writeKV("tran-window", strconv.Itoa(ov.TranWindow))
	}
	if ov.HandshakeTimeout > 0 {
		writeKV("handshake-timeout", strconv.Itoa(ov.HandshakeTimeout))
	}
	if p.UDP != nil {
		writeKV("udp", strconv.FormatBool(*p.UDP))
	}
	if p.MTU > 0 {
		writeKV("mtu", strconv.Itoa(p.MTU))
	}
	if p.RemoteDNSResolve {
		writeKV("remote-dns-resolve", "true")
	}
	if len(p.DNS) > 0 {
		writeKV("dns", FormatInlineStringList(p.DNS))
	}

	writeBlock("ca", ov.CA)
	writeBlock("cert", ov.Cert)
	writeBlock("key", ov.Key)
	writeBlock("tls-auth", ov.TLSAuth)
	if ov.KeyDirection != "" {
		writeKV("key-direction", YAMLQuote(ov.KeyDirection))
	}
	writeBlock("tls-crypt", ov.TLSCrypt)
	writeBlock("tls-crypt-v2", ov.TLSCryptV2)
}

// FormatProxyNamesYAML formats proxy names as an indented YAML sequence.
func FormatProxyNamesYAML(names []string, indent int) string {
	pad := strings.Repeat(" ", indent)
	var b strings.Builder
	for i, n := range names {
		if i > 0 {
			b.WriteByte('\n')
		}
		fmt.Fprintf(&b, "%s- %s", pad, YAMLString(n))
	}
	return b.String()
}

// FormatInlineStringList renders strings as a YAML flow sequence (`[a, b]`).
func FormatInlineStringList(items []string) string {
	parts := make([]string, len(items))
	for i, item := range items {
		parts[i] = YAMLString(item)
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

// FormatReserved renders a WireGuard `reserved` field either as an integer array `[a, b, c]` or a quoted string.
func FormatReserved(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
		return trimmed
	}
	if strings.Contains(trimmed, ",") {
		parts := strings.Split(trimmed, ",")
		validInts := true
		cleaned := make([]string, 0, len(parts))
		for _, part := range parts {
			p := strings.TrimSpace(part)
			if _, err := strconv.Atoi(p); err != nil {
				validInts = false
				break
			}
			cleaned = append(cleaned, p)
		}
		if validInts && len(cleaned) > 0 {
			return "[" + strings.Join(cleaned, ", ") + "]"
		}
	}
	return YAMLString(trimmed)
}

func formatIntOrString(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return `""`
	}
	if _, err := strconv.ParseInt(trimmed, 10, 64); err == nil {
		return trimmed
	}
	return YAMLString(trimmed)
}

// YAMLString formats a string as an unquoted scalar when safe, or double-quoted YAML otherwise.
func YAMLString(s string) string {
	if isSafeUnquotedYAML(s) {
		return s
	}
	return YAMLQuote(s)
}

// YAMLQuote always double-quotes and escapes a string for YAML.
func YAMLQuote(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(&b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

func isSafeUnquotedYAML(s string) bool {
	if s == "" {
		return false
	}
	if strings.TrimSpace(s) != s {
		return false
	}
	lower := strings.ToLower(s)
	switch lower {
	case "true", "false", "yes", "no", "on", "off", "y", "n", "null", "~":
		return false
	}
	if _, err := strconv.ParseFloat(s, 64); err == nil {
		return false
	}
	for i, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
		if i == 0 {
			switch r {
			case '-', '?', ':', ',', '[', ']', '{', '}', '#', '&', '*', '!', '|', '>', '\'', '"', '%', '@', '`':
				return false
			}
		}
		switch r {
		case ':', '#', '{', '}', '[', ']', '"', '\'', '\\', '=', ',', '&', '*', '`':
			return false
		}
	}
	return true
}
