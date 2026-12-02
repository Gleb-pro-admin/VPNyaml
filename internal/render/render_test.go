package render

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vpnyaml/internal/model"
)

func boolPtr(b bool) *bool { return &b }
func intPtr(i int) *int    { return &i }

func TestRenderBuiltinTemplateAWG3AndOpenVPN(t *testing.T) {
	proxies := []model.Proxy{
		{
			Name:             "awg3",
			SourceProtocol:   model.ProtocolAmneziaWG,
			Type:             model.ProxyTypeWireGuard,
			Server:           "192.0.2.1",
			Port:             51820,
			UDP:              boolPtr(true),
			MTU:              1360,
			DNS:              []string{"1.1.1.1"},
			RemoteDNSResolve: true,
			WireGuard: &model.WireGuardConfig{
				IP:         "10.0.0.2",
				PrivateKey: "priv=",
				PublicKey:  "pub=",
				AllowedIPs: []string{"0.0.0.0/0"},
				AmneziaWG: &model.AmneziaWGOption{
					Version:                3,
					Jc:                     intPtr(4),
					Jmin:                   intPtr(40),
					Jmax:                   intPtr(70),
					S1:                     intPtr(15),
					S2:                     intPtr(30),
					H1:                     "1000-2000",
					HeaderProtectionKey:    "hpk=",
					ContentPaddingAddition: "16-64",
					RandomTrailers:         boolPtr(true),
					DisableCookies:         boolPtr(false),
				},
			},
		},
		{
			Name:           "ovpn",
			SourceProtocol: model.ProtocolOpenVPN,
			Type:           model.ProxyTypeOpenVPN,
			Server:         "vpn.example.com",
			Port:           1194,
			UDP:            boolPtr(true),
			OpenVPN: &model.OpenVPNConfig{
				Proto:        "udp",
				Dev:          "tun",
				Username:     "user:1",
				Password:     "true",
				KeyDirection: "1",
				CA:           "-----BEGIN CERTIFICATE-----\nABC\n-----END CERTIFICATE-----",
			},
		},
	}

	out, err := Render(proxies, Options{ProxyGroup: "PROXY"})
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}
	text := string(out)

	checks := []string{
		"amnezia-wg-option:",
		"version: 3",
		`header-protection-key: "hpk="`,
		`content-padding-addition: "16-64"`,
		"random-trailers: true",
		"disable-cookies: false",
		`h1: "1000-2000"`,
		`username: "user:1"`,
		`password: "true"`,
		`key-direction: "1"`,
		"ca: |-",
		"name: Auto",
		`- "MATCH,PROXY"`,
	}
	for _, want := range checks {
		if !strings.Contains(text, want) {
			t.Errorf("rendered YAML missing %q\n--- OUTPUT ---\n%s", want, text)
		}
	}
}

func TestRenderCustomGoTemplate(t *testing.T) {
	dir := t.TempDir()
	tmplPath := filepath.Join(dir, "custom.tmpl")
	tmpl := `mode: global
proxies:
{{ .ProxiesYAML }}
# count={{ len .Proxies }}
`
	if err := os.WriteFile(tmplPath, []byte(tmpl), 0o644); err != nil {
		t.Fatal(err)
	}

	proxies := []model.Proxy{
		{
			Name:           "wg1",
			SourceProtocol: model.ProtocolWireGuard,
			Type:           model.ProxyTypeWireGuard,
			Server:         "198.51.100.1",
			Port:           51820,
			UDP:            boolPtr(true),
			WireGuard: &model.WireGuardConfig{
				IP:         "10.0.0.2",
				PrivateKey: "priv=",
				PublicKey:  "pub=",
			},
		},
	}

	out, err := Render(proxies, Options{TemplatePath: tmplPath})
	if err != nil {
		t.Fatalf("Render custom template failed: %v", err)
	}
	text := string(out)
	if !strings.Contains(text, "mode: global") || !strings.Contains(text, "# count=1") || !strings.Contains(text, "- name: wg1") {
		t.Fatalf("unexpected custom template output:\n%s", text)
	}
}

func TestRenderCustomPlainYAMLTemplate(t *testing.T) {
	dir := t.TempDir()
	tmplPath := filepath.Join(dir, "plain.yaml")
	plain := `mixed-port: 7890
mode: rule

proxies: []

proxy-groups:
  - name: Main
    type: select
    proxies:
      - DIRECT

rules:
  - MATCH,Main
`
	if err := os.WriteFile(tmplPath, []byte(plain), 0o644); err != nil {
		t.Fatal(err)
	}

	proxies := []model.Proxy{
		{
			Name:           "wg-plain",
			SourceProtocol: model.ProtocolWireGuard,
			Type:           model.ProxyTypeWireGuard,
			Server:         "198.51.100.2",
			Port:           51820,
			UDP:            boolPtr(true),
			WireGuard: &model.WireGuardConfig{
				IP:         "10.0.0.3",
				PrivateKey: "priv=",
				PublicKey:  "pub=",
			},
		},
	}

	out, err := Render(proxies, Options{TemplatePath: tmplPath, AppendGroups: true})
	if err != nil {
		t.Fatalf("Render plain YAML template failed: %v", err)
	}
	text := string(out)
	if strings.Contains(text, "proxies: []") {
		t.Fatalf("expected proxies: [] to be replaced:\n%s", text)
	}
	if !strings.Contains(text, "proxies:\n  - name: wg-plain") {
		t.Fatalf("expected wg-plain under proxies:\n%s", text)
	}
	idxWG := strings.Index(text, "      - wg-plain")
	idxDirect := strings.Index(text, "      - DIRECT")
	if idxWG == -1 || idxDirect == -1 || idxWG > idxDirect {
		t.Fatalf("expected wg-plain injected before DIRECT in proxy-groups:\n%s", text)
	}
}
