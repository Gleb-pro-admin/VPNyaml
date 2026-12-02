package model

// ProxyType identifies the mihomo outbound proxy type.
type ProxyType string

const (
	ProxyTypeWireGuard ProxyType = "wireguard"
	ProxyTypeOpenVPN   ProxyType = "openvpn"
)

// Protocol identifies the source VPN protocol before conversion.
type Protocol string

const (
	ProtocolWireGuard Protocol = "wireguard"
	ProtocolAmneziaWG Protocol = "amneziawg"
	ProtocolOpenVPN   Protocol = "openvpn"
)

// Proxy is the canonical representation of a converted VPN node ready for mihomo YAML rendering.
type Proxy struct {
	Name             string
	SourceProtocol   Protocol
	Type             ProxyType
	Server           string
	Port             int
	UDP              *bool
	MTU              int
	DNS              []string
	RemoteDNSResolve bool

	WireGuard *WireGuardConfig
	OpenVPN   *OpenVPNConfig
}

// WireGuardConfig holds mihomo WireGuard and optional AmneziaWG fields.
type WireGuardConfig struct {
	IP                  string
	IPv6                string
	PrivateKey          string
	PublicKey           string
	PreSharedKey        string
	AllowedIPs          []string
	PersistentKeepalive int
	Reserved            string
	Peers               []WireGuardPeer
	AmneziaWG           *AmneziaWGOption
}

// WireGuardPeer represents a single peer entry when a config defines multiple peers.
type WireGuardPeer struct {
	Server              string
	Port                int
	PublicKey           string
	PreSharedKey        string
	AllowedIPs          []string
	PersistentKeepalive int
	Reserved            string
}

// AmneziaWGOption holds AmneziaWG v1.0/v1.5/v2.0/v3.0/v3.1 obfuscation parameters for mihomo.
type AmneziaWGOption struct {
	Version int
	Jc      *int
	Jmin    *int
	Jmax    *int
	S1      *int
	S2      *int
	S3      *int
	S4      *int
	H1      string
	H2      string
	H3      string
	H4      string
	I1      string
	I2      string
	I3      string
	I4      string
	I5      string

	// AWG 3.0 / 3.1 parameters
	HeaderProtectionKey    string
	ContentPaddingAddition string
	RekeyAfterTime         string
	RekeyTimeout           string
	RejectAfterTime        string
	KeepaliveTimeout       string
	MaxHandshakeAttempts   string
	RandomTrailers         *bool
	DisableCookies         *bool
}

// OpenVPNConfig holds mihomo OpenVPN outbound fields.
type OpenVPNConfig struct {
	Proto               string
	Dev                 string
	Username            string
	Password            string
	CA                  string
	Cert                string
	Key                 string
	TLSAuth             string
	KeyDirection        string
	TLSCrypt            string
	TLSCryptV2          string
	Cipher              string
	DataCiphers         []string
	DataCiphersFallback string
	Auth                string
	CompLZO             string
	Ping                int
	PingRestart         int
	TranWindow          int
	HandshakeTimeout    int
}
