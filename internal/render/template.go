package render

import (
	"bytes"
	_ "embed"
	"fmt"
	"os"
	"strings"
	"text/template"

	"vpnyaml/internal/model"
)

//go:embed templates/base.yaml.tmpl
var builtinBaseTemplate string

// BuiltinTemplate returns the embedded default mihomo YAML template.
func BuiltinTemplate() string {
	return builtinBaseTemplate
}

// ProxyView exposes each Proxy alongside pre-rendered YAML helpers inside Go templates.
type ProxyView struct {
	model.Proxy
	YAML string
}

// TemplateData is the root context passed to Go text/template files.
type TemplateData struct {
	Proxies        []ProxyView
	ProxyNames     []string
	ProxiesYAML    string
	ProxyNamesYAML string
	ProxyGroup     string
	OutputName     string
}

// Options controls template selection and rendering behavior.
type Options struct {
	TemplatePath  string
	ProxyGroup    string
	OutputName    string
	AppendGroups  bool
}

// Render converts proxies into a full mihomo YAML configuration using either
// a custom template (Go text/template or plain YAML base) or the built-in base template.
func Render(proxies []model.Proxy, opts Options) ([]byte, error) {
	if len(proxies) == 0 {
		return nil, fmt.Errorf("no proxies to render")
	}
	if opts.ProxyGroup == "" {
		opts.ProxyGroup = "PROXY"
	}

	tmplText := builtinBaseTemplate
	isCustom := false
	if opts.TemplatePath != "" {
		raw, err := os.ReadFile(opts.TemplatePath)
		if err != nil {
			return nil, fmt.Errorf("read template %s: %w", opts.TemplatePath, err)
		}
		tmplText = strings.ReplaceAll(strings.TrimPrefix(string(raw), "\uFEFF"), "\r\n", "\n")
		isCustom = true
	}

	if !isCustom || strings.Contains(tmplText, "{{") {
		return renderGoTemplate(tmplText, proxies, opts)
	}
	return injectIntoPlainYAML(tmplText, proxies, opts), nil
}

func renderGoTemplate(tmplText string, proxies []model.Proxy, opts Options) ([]byte, error) {
	views := make([]ProxyView, len(proxies))
	names := make([]string, len(proxies))
	for i, p := range proxies {
		views[i] = ProxyView{
			Proxy: p,
			YAML:  FormatProxyItem(p, 2),
		}
		names[i] = p.Name
	}

	data := TemplateData{
		Proxies:        views,
		ProxyNames:     names,
		ProxiesYAML:    FormatProxiesYAML(proxies),
		ProxyNamesYAML: FormatProxyNamesYAML(names, 6),
		ProxyGroup:     opts.ProxyGroup,
		OutputName:     opts.OutputName,
	}

	funcs := template.FuncMap{
		"yamlScalar": YAMLString,
		"yamlQuote":  YAMLQuote,
		"indent":     indentText,
		"join":       strings.Join,
		"hasOpenVPN": func() bool {
			return hasProtocol(proxies, model.ProtocolOpenVPN)
		},
		"hasWireGuard": func() bool {
			return hasProtocol(proxies, model.ProtocolWireGuard)
		},
		"hasAmneziaWG": func() bool {
			return hasProtocol(proxies, model.ProtocolAmneziaWG)
		},
	}

	t, err := template.New("mihomo").Funcs(funcs).Parse(tmplText)
	if err != nil {
		return nil, fmt.Errorf("parse template: %w", err)
	}

	var buf bytes.Buffer
	if err := t.Execute(&buf, data); err != nil {
		return nil, fmt.Errorf("execute template: %w", err)
	}
	out := buf.Bytes()
	if len(out) > 0 && out[len(out)-1] != '\n' {
		out = append(out, '\n')
	}
	return out, nil
}

func hasProtocol(proxies []model.Proxy, proto model.Protocol) bool {
	for _, p := range proxies {
		if p.SourceProtocol == proto {
			return true
		}
	}
	return false
}

func indentText(spaces int, text string) string {
	if spaces <= 0 || text == "" {
		return text
	}
	pad := strings.Repeat(" ", spaces)
	lines := strings.Split(text, "\n")
	for i, l := range lines {
		if l != "" {
			lines[i] = pad + l
		}
	}
	return strings.Join(lines, "\n")
}

// injectIntoPlainYAML merges converted proxies into a plain mihomo YAML configuration file
// that does not use Go template syntax.
func injectIntoPlainYAML(yamlText string, proxies []model.Proxy, opts Options) []byte {
	lines := strings.Split(strings.TrimRight(yamlText, "\n"), "\n")
	names := make([]string, len(proxies))
	for i, p := range proxies {
		names[i] = p.Name
	}

	lines = injectProxiesSection(lines, proxies)
	lines = injectProxyGroupsSection(lines, names, opts.AppendGroups)

	out := strings.Join(lines, "\n") + "\n"
	return []byte(out)
}

func injectProxiesSection(lines []string, proxies []model.Proxy) []string {
	proxyLines := strings.Split(FormatProxiesYAML(proxies), "\n")
	start, end, inlineVal, found := findTopLevelSection(lines, "proxies")
	if found {
		if inlineVal == "[]" {
			lines[start] = "proxies:"
			return insertLines(lines, start+1, proxyLines)
		}
		insertAt := trimTrailingBlanks(lines, start+1, end)
		return insertLines(lines, insertAt, proxyLines)
	}

	block := append([]string{"proxies:"}, proxyLines...)
	if pgStart, _, _, ok := findTopLevelSection(lines, "proxy-groups"); ok {
		return insertLines(lines, pgStart, append(block, ""))
	}
	if rStart, _, _, ok := findTopLevelSection(lines, "rules"); ok {
		return insertLines(lines, rStart, append(block, ""))
	}
	if len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) != "" {
		lines = append(lines, "")
	}
	return append(lines, block...)
}

func injectProxyGroupsSection(lines []string, names []string, appendGroups bool) []string {
	replacedPlaceholder := false
	var out []string
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "__PROXY_NAMES__" || trimmed == "- __PROXY_NAMES__" {
			indent := countLeadingSpaces(line)
			out = append(out, strings.Split(FormatProxyNamesYAML(names, indent), "\n")...)
			replacedPlaceholder = true
			continue
		}
		out = append(out, line)
	}
	if replacedPlaceholder || !appendGroups {
		return out
	}

	pgStart, pgEnd, _, found := findTopLevelSection(out, "proxy-groups")
	if !found {
		return out
	}

	// Inject into the first proxy-group's `proxies:` list (or any empty `proxies: []`).
	for i := pgStart + 1; i < pgEnd; i++ {
		trimmed := strings.TrimSpace(out[i])
		if strings.HasPrefix(trimmed, "proxies:") {
			keyIndent := countLeadingSpaces(out[i])
			rest := strings.TrimSpace(strings.TrimPrefix(trimmed, "proxies:"))
			rest = stripYAMLInlineComment(rest)
			itemIndent := keyIndent + 2
			nameLines := strings.Split(FormatProxyNamesYAML(names, itemIndent), "\n")

			if rest == "[]" {
				out[i] = strings.Repeat(" ", keyIndent) + "proxies:"
				return insertLines(out, i+1, nameLines)
			}

			// Find existing items in this group's `proxies:` list.
			listEnd := i + 1
			firstBuiltin := -1
			for j := i + 1; j < pgEnd; j++ {
				lineTrim := strings.TrimSpace(out[j])
				if lineTrim == "" || strings.HasPrefix(lineTrim, "#") {
					continue
				}
				ind := countLeadingSpaces(out[j])
				if ind <= keyIndent && !strings.HasPrefix(lineTrim, "-") {
					break
				}
				if strings.HasPrefix(lineTrim, "-") && ind < keyIndent {
					break
				}
				if strings.HasPrefix(lineTrim, "-") {
					itemIndent = ind
					val := strings.TrimSpace(strings.TrimPrefix(lineTrim, "-"))
					if firstBuiltin == -1 && (val == "DIRECT" || val == "REJECT") {
						firstBuiltin = j
					}
				}
				listEnd = j + 1
			}

			nameLines = strings.Split(FormatProxyNamesYAML(names, itemIndent), "\n")
			insertAt := listEnd
			if firstBuiltin != -1 {
				insertAt = firstBuiltin
			} else {
				insertAt = trimTrailingBlanks(out, i+1, listEnd)
			}
			return insertLines(out, insertAt, nameLines)
		}
	}
	return out
}

func findTopLevelSection(lines []string, key string) (start int, end int, inlineVal string, found bool) {
	prefix := key + ":"
	for i, line := range lines {
		if len(line) == 0 || line[0] == ' ' || line[0] == '\t' || line[0] == '#' || line[0] == '-' {
			continue
		}
		if strings.HasPrefix(line, prefix) {
			val := strings.TrimSpace(strings.TrimPrefix(line, prefix))
			val = stripYAMLInlineComment(val)
			endIdx := len(lines)
			for j := i + 1; j < len(lines); j++ {
				l := lines[j]
				if len(l) > 0 && l[0] != ' ' && l[0] != '\t' && l[0] != '#' && l[0] != '-' {
					if strings.Contains(l, ":") {
						endIdx = j
						break
					}
				}
			}
			return i, endIdx, val, true
		}
	}
	return -1, -1, "", false
}

func stripYAMLInlineComment(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] == '#' && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t') {
			return strings.TrimSpace(s[:i])
		}
	}
	return strings.TrimSpace(s)
}

func countLeadingSpaces(s string) int {
	n := 0
	for n < len(s) && s[n] == ' ' {
		n++
	}
	return n
}

func trimTrailingBlanks(lines []string, minIdx, endIdx int) int {
	pos := endIdx
	for pos > minIdx && strings.TrimSpace(lines[pos-1]) == "" {
		pos--
	}
	return pos
}

func insertLines(dst []string, idx int, extra []string) []string {
	out := make([]string, 0, len(dst)+len(extra))
	out = append(out, dst[:idx]...)
	out = append(out, extra...)
	out = append(out, dst[idx:]...)
	return out
}
