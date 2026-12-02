package app

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const sampleWG = `[Interface]
PrivateKey = privWG=
Address = 10.0.0.2/32

[Peer]
PublicKey = pubWG=
Endpoint = 198.51.100.10:51820
AllowedIPs = 0.0.0.0/0
`

const sampleAWG3 = `[Interface]
PrivateKey = privAWG=
Address = 10.0.1.2/32
Jc = 4
Jmin = 40
Jmax = 70
S1 = 15
S2 = 30
H1 = 1
H2 = 2
H3 = 3
H4 = 4
HeaderProtectionKey = hpkAWG=

[Peer]
PublicKey = pubAWG=
Endpoint = 198.51.100.20:443
AllowedIPs = 0.0.0.0/0
`

const sampleOVPN = `client
dev tun
proto udp
remote vpn.example.org 1194
<ca>
-----BEGIN CERTIFICATE-----
TESTCA
-----END CERTIFICATE-----
</ca>
`

func TestRunSingleFile(t *testing.T) {
	dir := t.TempDir()
	inPath := filepath.Join(dir, "node.conf")
	outPath := filepath.Join(dir, "out", "converted.yaml")
	if err := os.WriteFile(inPath, []byte(sampleAWG3), 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := Run(Config{
		File:         inPath,
		Out:          outPath,
		Name:         "custom-awg",
		AppendGroups: true,
	})
	if err != nil {
		t.Fatalf("Run single file failed: %v", err)
	}
	if len(res.Outputs) != 1 || res.Outputs[0] != outPath {
		t.Fatalf("unexpected outputs: %v", res.Outputs)
	}
	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if !strings.Contains(text, "name: custom-awg") || !strings.Contains(text, "version: 3") {
		t.Fatalf("unexpected single-file output:\n%s", text)
	}
}

func TestRunBatchOneToOneAndManyToOne(t *testing.T) {
	inDir := t.TempDir()
	subDir := filepath.Join(inDir, "eu")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(inDir, "wg.conf"), []byte(sampleWG), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(subDir, "awg.conf"), []byte(sampleAWG3), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(inDir, "ovpn.ovpn"), []byte(sampleOVPN), 0o644); err != nil {
		t.Fatal(err)
	}
	// Duplicate basename in subdir to exercise name deduplication in many-to-one.
	if err := os.WriteFile(filepath.Join(subDir, "wg.conf"), []byte(sampleWG), 0o644); err != nil {
		t.Fatal(err)
	}

	outDir := filepath.Join(t.TempDir(), "one2one")
	res1, err := Run(Config{
		Dir:          inDir,
		Out:          outDir,
		Mode:         ModeOneToOne,
		Recursive:    true,
		AppendGroups: true,
		Stderr:       &bytes.Buffer{},
	})
	if err != nil {
		t.Fatalf("one-to-one failed: %v", err)
	}
	if len(res1.Outputs) != 4 {
		t.Fatalf("expected 4 output files, got %d (%v)", len(res1.Outputs), res1.Outputs)
	}
	if _, err := os.Stat(filepath.Join(outDir, "eu", "awg.yaml")); err != nil {
		t.Fatalf("expected mirrored subdir output eu/awg.yaml: %v", err)
	}

	mergedPath := filepath.Join(t.TempDir(), "merged.yaml")
	res2, err := Run(Config{
		Dir:          inDir,
		Out:          mergedPath,
		Mode:         ModeManyToOne,
		Recursive:    true,
		AppendGroups: true,
		Stderr:       &bytes.Buffer{},
	})
	if err != nil {
		t.Fatalf("many-to-one failed: %v", err)
	}
	if len(res2.Outputs) != 1 || res2.Outputs[0] != mergedPath {
		t.Fatalf("unexpected many-to-one outputs: %v", res2.Outputs)
	}
	merged, err := os.ReadFile(mergedPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(merged)
	for _, want := range []string{"- name: wg\n", "- name: wg-2\n", "- name: awg\n", "- name: ovpn\n"} {
		if !strings.Contains(text, want) {
			t.Errorf("merged YAML missing %q\n%s", want, text)
		}
	}
}

func TestRunRejectsBothFileAndDir(t *testing.T) {
	_, err := Run(Config{File: "a.conf", Dir: "folder"})
	if err == nil {
		t.Fatal("expected error when both -file and -dir are specified")
	}
}
