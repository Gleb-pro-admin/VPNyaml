package parser

import (
	"os"
	"path/filepath"
	"testing"

	"vpnyaml/internal/model"
)

func TestParseWireGuardStandard(t *testing.T) {
	conf := `
[Interface]
PrivateKey = aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa=
Address = 10.8.0.2/32, fd00:10::2/128
DNS = 1.1.1.1, 8.8.8.8
MTU = 1420

[Peer]
PublicKey = bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb=
PresharedKey = ccccccccccccccccccccccccccccccccccccccccccc=
Endpoint = 203.0.113.10:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
`
	proxies, err := ParseBytes([]byte(conf), "wg-home", "", ".conf")
	if err != nil {
		t.Fatalf("ParseBytes failed: %v", err)
	}
	if len(proxies) != 1 {
		t.Fatalf("expected 1 proxy, got %d", len(proxies))
	}
	p := proxies[0]
	if p.SourceProtocol != model.ProtocolWireGuard || p.Type != model.ProxyTypeWireGuard {
		t.Fatalf("unexpected protocol/type: %s / %s", p.SourceProtocol, p.Type)
	}
	if p.Server != "203.0.113.10" || p.Port != 51820 {
		t.Fatalf("unexpected endpoint: %s:%d", p.Server, p.Port)
	}
	if p.WireGuard == nil {
		t.Fatal("WireGuard config is nil")
	}
	if p.WireGuard.IP != "10.8.0.2" || p.WireGuard.IPv6 != "fd00:10::2" {
		t.Fatalf("unexpected tunnel IPs: v4=%q v6=%q", p.WireGuard.IP, p.WireGuard.IPv6)
	}
	if p.WireGuard.AmneziaWG != nil {
		t.Fatal("expected AmneziaWG options to be nil for standard WireGuard")
	}
	if p.MTU != 1420 || len(p.DNS) != 2 || !p.RemoteDNSResolve {
		t.Fatalf("unexpected MTU/DNS: mtu=%d dns=%v remote=%v", p.MTU, p.DNS, p.RemoteDNSResolve)
	}
}

func TestParseAmneziaWG3(t *testing.T) {
	conf := "\uFEFF" + `[Interface]
PrivateKey = privateKeyBase64=
Address = 10.10.0.2/32
DNS = 1.1.1.1
MTU = 1360
Jc = 6
Jmin = 10
Jmax = 80
S1 = 0
S2 = 0
S3 = 209
S4 = 12
H1 = 100000-200000
H2 = 200001-300000
H3 = 300001-400000
H4 = 400001-500000
I1 = <b 0xc100000001><rc 16>
I2 = ""
HeaderProtectionKey = headerProtKeyBase64=
ContentPaddingAddition = 16-64
RekeyAfterTime = 100-120
RekeyTimeout = 3-8
RejectAfterTime = 150-180
KeepaliveTimeout = 7-13
MaxHandshakeAttempts = 15-20
RandomTrailers = on
DisableCookies = true

[Peer]
PublicKey = serverPubKeyBase64=
Endpoint = [2001:db8::1]:443
AllowedIPs = 0.0.0.0/0, ::/0
`
	proxies, err := ParseBytes([]byte(conf), "awg3-node", "", ".conf")
	if err != nil {
		t.Fatalf("ParseBytes failed: %v", err)
	}
	p := proxies[0]
	if p.SourceProtocol != model.ProtocolAmneziaWG {
		t.Fatalf("expected ProtocolAmneziaWG, got %s", p.SourceProtocol)
	}
	if p.Server != "2001:db8::1" || p.Port != 443 {
		t.Fatalf("unexpected IPv6 endpoint: %s:%d", p.Server, p.Port)
	}
	awg := p.WireGuard.AmneziaWG
	if awg == nil {
		t.Fatal("expected AmneziaWG options")
	}
	if awg.Version != 3 {
		t.Fatalf("expected auto-detected AWG version 3, got %d", awg.Version)
	}
	if awg.S1 == nil || *awg.S1 != 0 || awg.S4 == nil || *awg.S4 != 12 {
		t.Fatalf("unexpected S1/S4: s1=%v s4=%v", awg.S1, awg.S4)
	}
	if awg.H1 != "100000-200000" {
		t.Fatalf("unexpected H1: %q", awg.H1)
	}
	if awg.I1 != "<b 0xc100000001><rc 16>" || awg.I2 != "" {
		t.Fatalf("unexpected I1/I2: i1=%q i2=%q", awg.I1, awg.I2)
	}
	if awg.HeaderProtectionKey != "headerProtKeyBase64=" || awg.ContentPaddingAddition != "16-64" {
		t.Fatalf("unexpected AWG3 fields: %+v", awg)
	}
	if awg.RandomTrailers == nil || !*awg.RandomTrailers {
		t.Fatal("expected RandomTrailers=true")
	}
	if awg.DisableCookies == nil || !*awg.DisableCookies {
		t.Fatal("expected DisableCookies=true")
	}
}

func TestParseOpenVPNInlineAndMultiRemote(t *testing.T) {
	ovpn := `
client
dev tun
proto udp
remote vpn1.example.com 1194
remote vpn2.example.com 443 tcp
cipher AES-256-GCM
data-ciphers AES-256-GCM:AES-128-GCM
data-ciphers-fallback AES-256-CBC
auth SHA256
key-direction 1
comp-lzo no
keepalive 10 60
tun-mtu 1450
dhcp-option DNS 9.9.9.9

<ca>
-----BEGIN CERTIFICATE-----
CA_BODY
-----END CERTIFICATE-----
</ca>

<tls-auth>
-----BEGIN OpenVPN Static key V1-----
TA_BODY
-----END OpenVPN Static key V1-----
</tls-auth>

<auth-user-pass>
alice
s3cr3t
</auth-user-pass>
`
	proxies, err := ParseBytes([]byte(ovpn), "corp", "", ".ovpn")
	if err != nil {
		t.Fatalf("ParseBytes failed: %v", err)
	}
	if len(proxies) != 2 {
		t.Fatalf("expected 2 proxies for 2 remotes, got %d", len(proxies))
	}

	if proxies[0].Name != "corp-1" || proxies[0].Port != 1194 || proxies[0].OpenVPN.Proto != "udp" || !*proxies[0].UDP {
		t.Fatalf("unexpected first remote proxy: %+v", proxies[0])
	}
	if proxies[1].Name != "corp-2" || proxies[1].Port != 443 || proxies[1].OpenVPN.Proto != "tcp" || *proxies[1].UDP {
		t.Fatalf("unexpected second remote proxy: %+v", proxies[1])
	}

	ov := proxies[0].OpenVPN
	if ov.Username != "alice" || ov.Password != "s3cr3t" {
		t.Fatalf("unexpected credentials: %q / %q", ov.Username, ov.Password)
	}
	if ov.KeyDirection != "1" || ov.Auth != "SHA256" || ov.Cipher != "AES-256-GCM" {
		t.Fatalf("unexpected crypto fields: %+v", ov)
	}
	if len(ov.DataCiphers) != 2 || ov.DataCiphers[0] != "AES-256-GCM" {
		t.Fatalf("unexpected data-ciphers: %v", ov.DataCiphers)
	}
	if ov.Ping != 10 || ov.PingRestart != 60 || proxies[0].MTU != 1450 {
		t.Fatalf("unexpected keepalive/mtu: ping=%d restart=%d mtu=%d", ov.Ping, ov.PingRestart, proxies[0].MTU)
	}
}

func TestParseOpenVPNExternalFiles(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ca.crt"), []byte("-----BEGIN CERTIFICATE-----\nEXTCA\n-----END CERTIFICATE-----\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "auth.txt"), []byte("bob\npass123\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ovpnPath := filepath.Join(dir, "client.ovpn")
	ovpnBody := "client\ndev tun\nremote 198.51.100.5 1194\nca ca.crt\nauth-user-pass auth.txt\n"
	if err := os.WriteFile(ovpnPath, []byte(ovpnBody), 0o644); err != nil {
		t.Fatal(err)
	}

	proxies, err := ParseFile(ovpnPath, "")
	if err != nil {
		t.Fatalf("ParseFile failed: %v", err)
	}
	if len(proxies) != 1 {
		t.Fatalf("expected 1 proxy, got %d", len(proxies))
	}
	if proxies[0].Name != "client" || proxies[0].OpenVPN.Username != "bob" || proxies[0].OpenVPN.Password != "pass123" {
		t.Fatalf("unexpected external parsed fields: %+v", proxies[0].OpenVPN)
	}
	if proxies[0].OpenVPN.CA == "" {
		t.Fatal("expected external CA to be loaded")
	}
}
