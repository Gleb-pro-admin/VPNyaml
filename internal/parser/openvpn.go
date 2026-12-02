package parser

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"

	"vpnyaml/internal/model"
)

type ovpnRemote struct {
	host  string
	port  int
	proto string
}

// ParseOpenVPN parses an OpenVPN (.ovpn) configuration into one or more mihomo Proxy items.
// Multiple `remote` entries yield separate Proxy entries named `<name>-1`, `<name>-2`, etc.
func ParseOpenVPN(content string, name string, baseDir string) ([]model.Proxy, error) {
	var (
		cfg        = model.OpenVPNConfig{Proto: "udp", Dev: "tun"}
		remotes    []ovpnRemote
		globalPort int
		mtu        int
		dnsList    []string

		activeBlock string
		blockLines  []string
	)

	normalized := strings.ReplaceAll(content, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")

	for lineIdx, raw := range lines {
		trimmed := strings.TrimSpace(raw)

		if activeBlock != "" {
			endTag := "</" + activeBlock + ">"
			if strings.EqualFold(trimmed, endTag) {
				blockText := cleanInlineBlock(blockLines)
				if err := assignOpenVPNBlock(activeBlock, blockText, &cfg); err != nil {
					return nil, fmt.Errorf("line %d <%s>: %w", lineIdx+1, activeBlock, err)
				}
				activeBlock = ""
				blockLines = nil
				continue
			}
			blockLines = append(blockLines, strings.TrimRight(raw, "\r"))
			continue
		}

		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}

		if tag, ok := parseStartBlockTag(trimmed); ok {
			activeBlock = tag
			blockLines = nil
			continue
		}

		args := splitOpenVPNArgs(trimmed)
		if len(args) == 0 {
			continue
		}

		dir := strings.ToLower(args[0])
		rest := args[1:]

		switch dir {
		case "remote":
			if len(rest) == 0 {
				return nil, fmt.Errorf("line %d: remote missing host", lineIdx+1)
			}
			rem := ovpnRemote{host: rest[0]}
			if len(rest) >= 2 {
				p, err := strconv.Atoi(rest[1])
				if err != nil || p <= 0 || p > 65535 {
					return nil, fmt.Errorf("line %d: invalid remote port %q", lineIdx+1, rest[1])
				}
				rem.port = p
			}
			if len(rest) >= 3 {
				rem.proto = normalizeOpenVPNProto(rest[2])
			}
			remotes = append(remotes, rem)

		case "port", "rport":
			if len(rest) >= 1 {
				p, err := strconv.Atoi(rest[0])
				if err == nil && p > 0 && p <= 65535 {
					globalPort = p
				}
			}

		case "proto":
			if len(rest) >= 1 {
				cfg.Proto = normalizeOpenVPNProto(rest[0])
			}

		case "dev":
			if len(rest) >= 1 {
				d := strings.ToLower(rest[0])
				switch {
				case strings.HasPrefix(d, "tap"):
					cfg.Dev = "tap"
				default:
					cfg.Dev = "tun"
				}
			}

		case "cipher":
			if len(rest) >= 1 {
				cfg.Cipher = rest[0]
			}

		case "data-ciphers", "ncp-ciphers":
			if len(rest) >= 1 {
				for _, c := range strings.Split(rest[0], ":") {
					if c = strings.TrimSpace(c); c != "" {
						cfg.DataCiphers = append(cfg.DataCiphers, c)
					}
				}
			}

		case "data-ciphers-fallback":
			if len(rest) >= 1 {
				cfg.DataCiphersFallback = rest[0]
			}

		case "auth":
			if len(rest) >= 1 {
				cfg.Auth = rest[0]
			}

		case "key-direction":
			if len(rest) >= 1 {
				cfg.KeyDirection = rest[0]
			}

		case "comp-lzo":
			if len(rest) >= 1 {
				cfg.CompLZO = strings.ToLower(rest[0])
			} else {
				cfg.CompLZO = "yes"
			}

		case "compress":
			if len(rest) >= 1 && strings.EqualFold(rest[0], "lzo") {
				cfg.CompLZO = "yes"
			} else if cfg.CompLZO == "" {
				cfg.CompLZO = "no"
			}

		case "tun-mtu", "link-mtu":
			if len(rest) >= 1 {
				if n, err := strconv.Atoi(rest[0]); err == nil && n > 0 {
					mtu = n
				}
			}

		case "ping":
			if len(rest) >= 1 {
				if n, err := strconv.Atoi(rest[0]); err == nil && n > 0 {
					cfg.Ping = n
				}
			}

		case "ping-restart":
			if len(rest) >= 1 {
				if n, err := strconv.Atoi(rest[0]); err == nil && n > 0 {
					cfg.PingRestart = n
				}
			}

		case "keepalive":
			if len(rest) >= 2 {
				if p, err := strconv.Atoi(rest[0]); err == nil && p > 0 {
					cfg.Ping = p
				}
				if pr, err := strconv.Atoi(rest[1]); err == nil && pr > 0 {
					cfg.PingRestart = pr
				}
			}

		case "tran-window":
			if len(rest) >= 1 {
				if n, err := strconv.Atoi(rest[0]); err == nil && n > 0 {
					cfg.TranWindow = n
				}
			}

		case "hand-window":
			if len(rest) >= 1 {
				if n, err := strconv.Atoi(rest[0]); err == nil && n > 0 {
					cfg.HandshakeTimeout = n
				}
			}

		case "dhcp-option":
			if len(rest) >= 2 && strings.EqualFold(rest[0], "DNS") {
				dnsList = append(dnsList, rest[1])
			}

		case "ca":
			if len(rest) >= 1 {
				txt, err := readExternalFile(baseDir, rest[0])
				if err != nil {
					return nil, fmt.Errorf("line %d ca: %w", lineIdx+1, err)
				}
				cfg.CA = txt
			}

		case "cert":
			if len(rest) >= 1 {
				txt, err := readExternalFile(baseDir, rest[0])
				if err != nil {
					return nil, fmt.Errorf("line %d cert: %w", lineIdx+1, err)
				}
				cfg.Cert = txt
			}

		case "key":
			if len(rest) >= 1 {
				txt, err := readExternalFile(baseDir, rest[0])
				if err != nil {
					return nil, fmt.Errorf("line %d key: %w", lineIdx+1, err)
				}
				cfg.Key = txt
			}

		case "tls-auth":
			if len(rest) >= 1 {
				txt, err := readExternalFile(baseDir, rest[0])
				if err != nil {
					return nil, fmt.Errorf("line %d tls-auth: %w", lineIdx+1, err)
				}
				cfg.TLSAuth = txt
				if len(rest) >= 2 && cfg.KeyDirection == "" {
					cfg.KeyDirection = rest[1]
				}
			}

		case "tls-crypt":
			if len(rest) >= 1 {
				txt, err := readExternalFile(baseDir, rest[0])
				if err != nil {
					return nil, fmt.Errorf("line %d tls-crypt: %w", lineIdx+1, err)
				}
				cfg.TLSCrypt = txt
			}

		case "tls-crypt-v2":
			if len(rest) >= 1 {
				txt, err := readExternalFile(baseDir, rest[0])
				if err != nil {
					return nil, fmt.Errorf("line %d tls-crypt-v2: %w", lineIdx+1, err)
				}
				cfg.TLSCryptV2 = txt
			}

		case "auth-user-pass":
			if len(rest) >= 1 {
				txt, err := readExternalFile(baseDir, rest[0])
				if err != nil {
					return nil, fmt.Errorf("line %d auth-user-pass: %w", lineIdx+1, err)
				}
				assignAuthUserPass(txt, &cfg)
			}
		}
	}

	if activeBlock != "" {
		return nil, fmt.Errorf("unclosed <%s> block", activeBlock)
	}
	if len(remotes) == 0 {
		return nil, fmt.Errorf("openvpn config %q missing remote directive", name)
	}

	out := make([]model.Proxy, 0, len(remotes))
	for i, rem := range remotes {
		nodeName := name
		if len(remotes) > 1 {
			nodeName = fmt.Sprintf("%s-%d", name, i+1)
		}

		port := rem.port
		if port == 0 {
			port = globalPort
		}
		if port == 0 {
			port = 1194
		}

		proto := rem.proto
		if proto == "" {
			proto = cfg.Proto
		}
		if proto == "" {
			proto = "udp"
		}

		nodeCfg := cfg
		nodeCfg.Proto = proto
		if len(cfg.DataCiphers) > 0 {
			nodeCfg.DataCiphers = append([]string(nil), cfg.DataCiphers...)
		}

		isUDP := proto == "udp"
		out = append(out, model.Proxy{
			Name:             nodeName,
			SourceProtocol:   model.ProtocolOpenVPN,
			Type:             model.ProxyTypeOpenVPN,
			Server:           rem.host,
			Port:             port,
			UDP:              &isUDP,
			MTU:              mtu,
			DNS:              append([]string(nil), dnsList...),
			RemoteDNSResolve: len(dnsList) > 0,
			OpenVPN:          &nodeCfg,
		})
	}

	return out, nil
}

func parseStartBlockTag(line string) (string, bool) {
	if !strings.HasPrefix(line, "<") || !strings.HasSuffix(line, ">") || strings.HasPrefix(line, "</") {
		return "", false
	}
	tag := strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
	switch tag {
	case "ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2", "auth-user-pass", "extra-certs":
		return tag, true
	default:
		return "", false
	}
}

func assignOpenVPNBlock(tag, body string, cfg *model.OpenVPNConfig) error {
	switch tag {
	case "ca":
		cfg.CA = body
	case "extra-certs":
		if cfg.CA == "" {
			cfg.CA = body
		} else if body != "" {
			cfg.CA = cfg.CA + "\n" + body
		}
	case "cert":
		cfg.Cert = body
	case "key":
		cfg.Key = body
	case "tls-auth":
		cfg.TLSAuth = body
	case "tls-crypt":
		cfg.TLSCrypt = body
	case "tls-crypt-v2":
		cfg.TLSCryptV2 = body
	case "auth-user-pass":
		assignAuthUserPass(body, cfg)
	}
	return nil
}

func assignAuthUserPass(body string, cfg *model.OpenVPNConfig) {
	var creds []string
	for _, line := range strings.Split(strings.ReplaceAll(body, "\r\n", "\n"), "\n") {
		if trimmed := strings.TrimSpace(line); trimmed != "" {
			creds = append(creds, trimmed)
		}
	}
	if len(creds) >= 1 {
		cfg.Username = creds[0]
	}
	if len(creds) >= 2 {
		cfg.Password = creds[1]
	}
}

func cleanInlineBlock(lines []string) string {
	start := 0
	for start < len(lines) && strings.TrimSpace(lines[start]) == "" {
		start++
	}
	end := len(lines)
	for end > start && strings.TrimSpace(lines[end-1]) == "" {
		end--
	}
	return strings.Join(lines[start:end], "\n")
}

func readExternalFile(baseDir, ref string) (string, error) {
	if ref == "" {
		return "", fmt.Errorf("empty file path")
	}
	target := ref
	if !filepath.IsAbs(ref) {
		if baseDir == "" {
			return "", fmt.Errorf("cannot resolve relative path %q without base directory", ref)
		}
		target = filepath.Join(baseDir, ref)
	}
	data, err := os.ReadFile(target)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(strings.ReplaceAll(stripBOM(string(data)), "\r\n", "\n")), nil
}

func normalizeOpenVPNProto(p string) string {
	lower := strings.ToLower(strings.TrimSpace(p))
	switch {
	case strings.HasPrefix(lower, "tcp"):
		return "tcp"
	default:
		return "udp"
	}
}

func splitOpenVPNArgs(line string) []string {
	var args []string
	var cur strings.Builder
	var quote rune
	escaped := false

	flush := func() {
		if cur.Len() > 0 {
			args = append(args, cur.String())
			cur.Reset()
		}
	}

	for _, r := range line {
		if escaped {
			cur.WriteRune(r)
			escaped = false
			continue
		}
		if r == '\\' && quote != '\'' {
			escaped = true
			continue
		}
		if quote != 0 {
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
			continue
		}
		switch {
		case r == '"' || r == '\'':
			quote = r
		case r == '#' || r == ';':
			flush()
			return args
		case unicode.IsSpace(r):
			flush()
		default:
			cur.WriteRune(r)
		}
	}
	flush()
	return args
}
