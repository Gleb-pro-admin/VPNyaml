# vpnyaml

Go CLI tool for converting **OpenVPN** (`.ovpn`), **WireGuard** (`.conf`, `.wg`), and **AmneziaWG** including **AWG 3.0 / 3.1** (`.conf`, `.awg`) configuration files into **mihomo (PrizrakCore)** `.yaml` configurations.

## Build

```sh
go build -o vpnyaml .
```

Zero external Go dependencies are required (standard library only).

## Usage

Single-file and folder batch modes use separate command-line flags (`-file` vs `-dir`):

### 1. Single-file conversion (`-file`)

```sh
# Writes <input_stem>.yaml alongside the input file
vpnyaml -file wg0.conf

# Specify output path and custom proxy name
vpnyaml -file client.ovpn -out prizrak.yaml -name "My-OpenVPN"
```

### 2. Batch conversion (`-dir`)

**One-to-one** (`-mode one-to-one`, default for `-dir`) — converts each file in the folder into its own `.yaml` file:

```sh
vpnyaml -dir ./configs -mode one-to-one -out ./dist -recursive
```

**Many-to-one** (`-mode many-to-one`) — merges all converted nodes from the folder into a single mihomo `.yaml` configuration (automatically deduplicating proxy names and populating `proxy-groups`):

```sh
vpnyaml -dir ./configs -mode many-to-one -out ./mihomo.yaml -recursive
```

## Templates

### Built-in base template

Inspect the embedded base template at any time:

```sh
vpnyaml -dump-template > my-template.yaml
```

### Custom templates (`-template`)

> **Template format note:** Any file passed to `-template` is automatically classified by checking whether its contents include Go template delimiters (`{{`):
> - If `{{` is present, it is parsed and executed as a **Go `text/template`**.
> - If `{{` is absent, it is treated as a **plain mihomo `.yaml` base file** and updated in place without requiring template syntax.

#### 1. Go `text/template` format

Use standard Go `text/template` syntax (`{{ ... }}`). The template receives the following root fields:

| Field | Type | Description |
| :--- | :--- | :--- |
| `.Proxies` | `[]ProxyView` | Converted proxies; each item embeds `model.Proxy` (`.Name`, `.Type`, `.SourceProtocol`, `.Server`, `.Port`, `.WireGuard`, `.OpenVPN`, etc.) plus `.YAML` (rendered 2-space-indented YAML block) |
| `.ProxyNames` | `[]string` | Deduplicated list of converted proxy names |
| `.ProxiesYAML` | `string` | All converted proxies formatted as a 2-space-indented YAML sequence (`  - name: ...`) |
| `.ProxyNamesYAML` | `string` | All proxy names formatted as a 6-space-indented YAML sequence (`      - ...`) |
| `.ProxyGroup` | `string` | Value of `-proxy-group` (defaults to `PROXY`) |
| `.OutputName` | `string` | Output filename without extension |

Available template functions:
- `yamlScalar <string>` — formats a YAML scalar, quoting only when required.
- `yamlQuote <string>` — always double-quotes and escapes a string for YAML.
- `indent <spaces> <text>` — indents non-empty lines by `<spaces>` spaces.
- `join <sep> <slice>` — joins a `[]string` using `<sep>`.
- `hasOpenVPN`, `hasWireGuard`, `hasAmneziaWG` — return `true` if at least one converted proxy originated from that protocol.

Example Go template:

```yaml
mixed-port: 7890
mode: rule

proxies:
{{ .ProxiesYAML }}

proxy-groups:
  - name: {{ yamlScalar .ProxyGroup }}
    type: select
    proxies:
{{ .ProxyNamesYAML }}
      - DIRECT

rules:
  - {{ yamlScalar (printf "MATCH,%s" .ProxyGroup) }}
```

#### 2. Plain mihomo `.yaml` format

You can pass an existing mihomo / PrizrakCore `.yaml` config directly without adding any `{{ ... }}` tags:
- **`proxies:` section:** Replaces `proxies: []`, appends to an existing `proxies:` list, or creates a top-level `proxies:` block before `proxy-groups:` / `rules:` if missing.
- **`proxy-groups:` section:**
  - If any line is `- __PROXY_NAMES__` or `__PROXY_NAMES__`, it is replaced (preserving indentation) with the converted proxy names.
  - Otherwise, when `-append-groups=true` (default), proxy names are inserted into the first group's `proxies:` list (before `DIRECT` / `REJECT` if present). Pass `-append-groups=false` to leave `proxy-groups:` untouched.

Example plain YAML base template:

```yaml
mixed-port: 7890
mode: rule
proxies: []

proxy-groups:
  - name: Main
    type: select
    proxies:
      - __PROXY_NAMES__
      - DIRECT

rules:
  - MATCH,Main
```

## CLI Flags

| Flag | Description |
| :--- | :--- |
| `-file <path>` | Single input configuration file (`.ovpn`, `.conf`, `.wg`, `.awg`) |
| `-dir <folder>` | Folder containing input configuration files for batch processing |
| `-mode <mode>` | Batch mode for `-dir`: `one-to-one` (`1:1`) or `many-to-one` (`m:1`) |
| `-out <path>` | Output `.yaml` file (`-file` / `many-to-one`) or output directory (`one-to-one`) |
| `-template <path>` | Custom Go template or plain mihomo `.yaml` base file |
| `-name <name>` | Override proxy name in `-file` mode |
| `-proxy-group <name>` | Primary `select` group name for the built-in template (default `PROXY`) |
| `-recursive` | Scan subdirectories recursively in `-dir` mode |
| `-strict` | Fail batch processing immediately on an invalid/unsupported file |
| `-append-groups` | Inject proxy names into `proxy-groups` for plain YAML templates (default `true`) |
| `-dump-template` | Print the built-in base template to stdout and exit |
