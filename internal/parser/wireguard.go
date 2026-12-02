package parser

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"vpnyaml/internal/model"
)

var awgKeySet = map[string]bool{
	"jc":                     true,
	"jmin":                   true,
	"jmax":                   true,
	"s1":                     true,
	"s2":                     true,
	"s3":                     true,
	"s4":                     true,
	"h1":                     true,
	"h2":                     true,
	"h3":                     true,
	"h4":                     true,
	"i1":                     true,
	"i2":                     true,
	"i3":                     true,
	"i4":                     true,
	"i5":                     true,
	"headerprotectionkey":    true,
	"contentpaddingaddition": true,
	"rekeyaftertime":         true,
	"rekeytimeout":           true,
	"rejectaftertime":        true,
	"keepalivetimeout":       true,
	"maxhandshakeattempts":   true,
	"randomtrailers":         true,
	"disablecookies":         true,
}

func isAmneziaWGKey(key string) bool {
	return awgKeySet[normalizeINIKey(key)]
}

func normalizeINIKey(key string) string {
	key = strings.ToLower(strings.TrimSpace(key))
	key = strings.ReplaceAll(key, "-", "")
	key = strings.ReplaceAll(key, "_", "")
	return key
}

// ParseWireGuard parses a WireGuard or AmneziaWG (1.0 through 3.1) INI configuration.
func ParseWireGuard(content string, name string) (model.Proxy, error) {
	type sectionKind int
	const (
		sectionNone sectionKind = iota
		sectionInterface
		sectionPeer
	)

	var (
		section = sectionNone
		wg      = model.WireGuardConfig{}
		awg     = model.AmneziaWGOption{}
		hasAWG  bool
		hasV2   bool
		hasV3   bool
		peers   []model.WireGuardPeer
		curPeer *model.WireGuardPeer
		dnsList []string
		mtu     int
	)

	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	for lineIdx, raw := range lines {
		line := stripINIComment(raw)
		if line == "" {
			continue
		}

		lower := strings.ToLower(line)
		switch lower {
		case "[interface]":
			section = sectionInterface
			curPeer = nil
			continue
		case "[peer]":
			section = sectionPeer
			peers = append(peers, model.WireGuardPeer{})
			curPeer = &peers[len(peers)-1]
			continue
		}

		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = sectionNone
			curPeer = nil
			continue
		}

		rawKey, rawVal, ok := strings.Cut(line, "=")
		if !ok {
			return model.Proxy{}, fmt.Errorf("line %d: expected key = value, got %q", lineIdx+1, line)
		}
		key := normalizeINIKey(rawKey)
		val := strings.TrimSpace(rawVal)

		switch section {
		case sectionInterface:
			switch key {
			case "privatekey":
				wg.PrivateKey = val
			case "address":
				if err := parseInterfaceAddresses(val, &wg.IP, &wg.IPv6); err != nil {
					return model.Proxy{}, fmt.Errorf("line %d Address: %w", lineIdx+1, err)
				}
			case "dns":
				dnsList = append(dnsList, splitCSV(val)...)
			case "mtu":
				n, err := strconv.Atoi(val)
				if err != nil {
					return model.Proxy{}, fmt.Errorf("line %d MTU %q: %w", lineIdx+1, val, err)
				}
				mtu = n
			case "reserved":
				wg.Reserved = val
			case "version":
				n, err := strconv.Atoi(val)
				if err != nil {
					return model.Proxy{}, fmt.Errorf("line %d Version %q: %w", lineIdx+1, val, err)
				}
				awg.Version = n
			case "jc":
				ptr, err := parseIntPtr(val)
				if err != nil {
					return model.Proxy{}, fmt.Errorf("line %d Jc: %w", lineIdx+1, err)
				}
				awg.Jc = ptr
				hasAWG = true
			case "jmin":
				ptr, err := parseIntPtr(val)
				if err != nil {
					return model.Proxy{}, fmt.Errorf("line %d Jmin: %w", lineIdx+1, err)
				}
				awg.Jmin = ptr
				hasAWG = true
			case "jmax":
				ptr, err := parseIntPtr(val)
				if err != nil {
					return model.Proxy{}, fmt.Errorf("line %d Jmax: %w", lineIdx+1, err)
				}
				awg.Jmax = ptr
				hasAWG = true
			case "s1":
				ptr, err := parseIntPtr(val)
				if err != nil {
					return model.Proxy{}, fmt.Errorf("line %d S1: %w", lineIdx+1, err)
				}
				awg.S1 = ptr
				hasAWG = true
			case "s2":
				ptr, err := parseIntPtr(val)
				if err != nil {
					return model.Proxy{}, fmt.Errorf("line %d S2: %w", lineIdx+1, err)
				}
				awg.S2 = ptr
				hasAWG = true
			case "s3":
				ptr, err := parseIntPtr(val)
				if err != nil {
					return model.Proxy{}, fmt.Errorf("line %d S3: %w", lineIdx+1, err)
				}
				awg.S3 = ptr
				hasAWG = true
				hasV2 = true
			case "s4":
				ptr, err := parseIntPtr(val)
				if err != nil {
					return model.Proxy{}, fmt.Errorf("line %d S4: %w", lineIdx+1, err)
				}
				awg.S4 = ptr
				hasAWG = true
				hasV2 = true
			case "h1":
				awg.H1 = val
				hasAWG = true
				if strings.Contains(val, "-") {
					hasV2 = true
				}
			case "h2":
				awg.H2 = val
				hasAWG = true
				if strings.Contains(val, "-") {
					hasV2 = true
				}
			case "h3":
				awg.H3 = val
				hasAWG = true
				if strings.Contains(val, "-") {
					hasV2 = true
				}
			case "h4":
				awg.H4 = val
				hasAWG = true
				if strings.Contains(val, "-") {
					hasV2 = true
				}
			case "i1":
				awg.I1 = unquoteOptional(val)
				hasAWG = true
				hasV2 = true
			case "i2":
				awg.I2 = unquoteOptional(val)
				hasAWG = true
				hasV2 = true
			case "i3":
				awg.I3 = unquoteOptional(val)
				hasAWG = true
				hasV2 = true
			case "i4":
				awg.I4 = unquoteOptional(val)
				hasAWG = true
				hasV2 = true
			case "i5":
				awg.I5 = unquoteOptional(val)
				hasAWG = true
				hasV2 = true
			case "headerprotectionkey":
				awg.HeaderProtectionKey = unquoteOptional(val)
				hasAWG = true
				hasV3 = true
			case "contentpaddingaddition":
				awg.ContentPaddingAddition = unquoteOptional(val)
				hasAWG = true
				hasV3 = true
			case "rekeyaftertime":
				awg.RekeyAfterTime = unquoteOptional(val)
				hasAWG = true
				hasV3 = true
			case "rekeytimeout":
				awg.RekeyTimeout = unquoteOptional(val)
				hasAWG = true
				hasV3 = true
			case "rejectaftertime":
				awg.RejectAfterTime = unquoteOptional(val)
				hasAWG = true
				hasV3 = true
			case "keepalivetimeout":
				awg.KeepaliveTimeout = unquoteOptional(val)
				hasAWG = true
				hasV3 = true
			case "maxhandshakeattempts":
				awg.MaxHandshakeAttempts = unquoteOptional(val)
				hasAWG = true
				hasV3 = true
			case "randomtrailers":
				b, err := parseBoolPtr(val)
				if err != nil {
					return model.Proxy{}, fmt.Errorf("line %d RandomTrailers: %w", lineIdx+1, err)
				}
				awg.RandomTrailers = b
				hasAWG = true
				hasV3 = true
			case "disablecookies":
				b, err := parseBoolPtr(val)
				if err != nil {
					return model.Proxy{}, fmt.Errorf("line %d DisableCookies: %w", lineIdx+1, err)
				}
				awg.DisableCookies = b
				hasAWG = true
				hasV3 = true
			}

		case sectionPeer:
			if curPeer == nil {
				continue
			}
			switch key {
			case "publickey":
				curPeer.PublicKey = val
			case "presharedkey":
				curPeer.PreSharedKey = val
			case "endpoint":
				host, port, err := parseEndpoint(val)
				if err != nil {
					return model.Proxy{}, fmt.Errorf("line %d Endpoint: %w", lineIdx+1, err)
				}
				curPeer.Server = host
				curPeer.Port = port
			case "allowedips":
				curPeer.AllowedIPs = append(curPeer.AllowedIPs, splitCSV(val)...)
			case "persistentkeepalive":
				n, err := strconv.Atoi(val)
				if err != nil {
					return model.Proxy{}, fmt.Errorf("line %d PersistentKeepalive %q: %w", lineIdx+1, val, err)
				}
				curPeer.PersistentKeepalive = n
			case "reserved":
				curPeer.Reserved = val
			}
		}
	}

	if wg.PrivateKey == "" {
		return model.Proxy{}, fmt.Errorf("wireguard config %q missing [Interface] PrivateKey", name)
	}
	if len(peers) == 0 {
		return model.Proxy{}, fmt.Errorf("wireguard config %q missing [Peer] section", name)
	}

	for i, peer := range peers {
		if peer.PublicKey == "" {
			return model.Proxy{}, fmt.Errorf("wireguard config %q peer %d missing PublicKey", name, i+1)
		}
		if peer.Server == "" || peer.Port == 0 {
			return model.Proxy{}, fmt.Errorf("wireguard config %q peer %d missing valid Endpoint", name, i+1)
		}
	}

	udpTrue := true
	sourceProto := model.ProtocolWireGuard
	if hasAWG {
		sourceProto = model.ProtocolAmneziaWG
		if awg.Version == 0 {
			switch {
			case hasV3:
				awg.Version = 3
			case hasV2:
				awg.Version = 2
			default:
				awg.Version = 1
			}
		}
		wg.AmneziaWG = &awg
	}

	proxy := model.Proxy{
		Name:             name,
		SourceProtocol:   sourceProto,
		Type:             model.ProxyTypeWireGuard,
		UDP:              &udpTrue,
		MTU:              mtu,
		DNS:              dnsList,
		RemoteDNSResolve: len(dnsList) > 0,
	}

	if len(peers) == 1 {
		p := peers[0]
		proxy.Server = p.Server
		proxy.Port = p.Port
		wg.PublicKey = p.PublicKey
		wg.PreSharedKey = p.PreSharedKey
		wg.AllowedIPs = p.AllowedIPs
		wg.PersistentKeepalive = p.PersistentKeepalive
		if wg.Reserved == "" && p.Reserved != "" {
			wg.Reserved = p.Reserved
		}
	} else {
		proxy.Server = peers[0].Server
		proxy.Port = peers[0].Port
		wg.Peers = peers
	}

	proxy.WireGuard = &wg
	return proxy, nil
}

func stripINIComment(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || strings.HasPrefix(s, "#") || strings.HasPrefix(s, ";") {
		return ""
	}
	inAngles := false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '<':
			inAngles = true
		case '>':
			inAngles = false
		case '#', ';':
			if !inAngles && i > 0 && (s[i-1] == ' ' || s[i-1] == '\t') {
				return strings.TrimSpace(s[:i])
			}
		}
	}
	return s
}

func parseInterfaceAddresses(val string, ipv4 *string, ipv6 *string) error {
	for _, entry := range splitCSV(val) {
		if strings.Contains(entry, "/") {
			prefix, err := netip.ParsePrefix(entry)
			if err != nil {
				return fmt.Errorf("invalid CIDR %q: %w", entry, err)
			}
			addr := prefix.Addr()
			if addr.Is4() && *ipv4 == "" {
				if prefix.Bits() == 32 {
					*ipv4 = addr.String()
				} else {
					*ipv4 = prefix.String()
				}
			} else if addr.Is6() && *ipv6 == "" {
				if prefix.Bits() == 128 {
					*ipv6 = addr.String()
				} else {
					*ipv6 = prefix.String()
				}
			}
			continue
		}

		addr, err := netip.ParseAddr(entry)
		if err != nil {
			return fmt.Errorf("invalid IP %q: %w", entry, err)
		}
		if addr.Is4() && *ipv4 == "" {
			*ipv4 = addr.String()
		} else if addr.Is6() && *ipv6 == "" {
			*ipv6 = addr.String()
		}
	}
	return nil
}

func parseEndpoint(val string) (string, int, error) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(val))
	if err != nil {
		return "", 0, fmt.Errorf("invalid endpoint %q: %w", val, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return "", 0, fmt.Errorf("invalid endpoint port %q", portStr)
	}
	return host, port, nil
}

func splitCSV(val string) []string {
	parts := strings.Split(val, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func parseIntPtr(val string) (*int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(val))
	if err != nil {
		return nil, err
	}
	return &n, nil
}

func parseBoolPtr(val string) (*bool, error) {
	switch strings.ToLower(strings.TrimSpace(val)) {
	case "true", "on", "1", "yes":
		b := true
		return &b, nil
	case "false", "off", "0", "no":
		b := false
		return &b, nil
	default:
		return nil, fmt.Errorf("invalid boolean value %q", val)
	}
}

func unquoteOptional(val string) string {
	val = strings.TrimSpace(val)
	if len(val) >= 2 {
		if (val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'') {
			return val[1 : len(val)-1]
		}
	}
	return val
}
