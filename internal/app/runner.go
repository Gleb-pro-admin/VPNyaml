package app

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"vpnyaml/internal/model"
	"vpnyaml/internal/parser"
	"vpnyaml/internal/render"
)

// BatchMode controls how folder inputs are converted.
type BatchMode string

const (
	ModeOneToOne  BatchMode = "one-to-one"
	ModeManyToOne BatchMode = "many-to-one"
)

// ParseBatchMode normalizes user-supplied mode strings.
func ParseBatchMode(raw string) (BatchMode, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "one-to-one", "one2one", "1:1", "1-to-1", "1to1":
		return ModeOneToOne, nil
	case "many-to-one", "many2one", "m:1", "m-to-1", "merge", "single":
		return ModeManyToOne, nil
	default:
		return "", fmt.Errorf("invalid mode %q (expected one-to-one or many-to-one)", raw)
	}
}

// Config configures a single-file or batch conversion run.
type Config struct {
	File         string
	Dir          string
	Out          string
	TemplatePath string
	Mode         BatchMode
	Recursive    bool
	Strict       bool
	Name         string
	ProxyGroup   string
	AppendGroups bool
	Stderr       io.Writer
}

// Result summarizes generated files and skipped inputs.
type Result struct {
	Outputs []string
	Skipped []string
}

// Run executes either single-file conversion or batch folder conversion.
func Run(cfg Config) (Result, error) {
	if cfg.Stderr == nil {
		cfg.Stderr = os.Stderr
	}
	if (cfg.File == "" && cfg.Dir == "") || (cfg.File != "" && cfg.Dir != "") {
		return Result{}, fmt.Errorf("specify exactly one of -file or -dir")
	}
	if cfg.ProxyGroup == "" {
		cfg.ProxyGroup = "PROXY"
	}
	if cfg.Mode == "" {
		cfg.Mode = ModeOneToOne
	}

	if cfg.File != "" {
		return runSingleFile(cfg)
	}
	return runBatchDir(cfg)
}

func runSingleFile(cfg Config) (Result, error) {
	info, err := os.Stat(cfg.File)
	if err != nil {
		return Result{}, fmt.Errorf("stat %s: %w", cfg.File, err)
	}
	if info.IsDir() {
		return Result{}, fmt.Errorf("-file %q is a directory; use -dir for folders", cfg.File)
	}

	proxies, err := parser.ParseFile(cfg.File, cfg.Name)
	if err != nil {
		return Result{}, err
	}
	dedupeNames(proxies)

	outPath := resolveSingleOutputPath(cfg.File, cfg.Out)
	outName := strings.TrimSuffix(filepath.Base(outPath), filepath.Ext(outPath))

	rendered, err := render.Render(proxies, render.Options{
		TemplatePath: cfg.TemplatePath,
		ProxyGroup:   cfg.ProxyGroup,
		OutputName:   outName,
		AppendGroups: cfg.AppendGroups,
	})
	if err != nil {
		return Result{}, err
	}

	if err := writeOutputFile(outPath, rendered); err != nil {
		return Result{}, err
	}
	return Result{Outputs: []string{outPath}}, nil
}

func runBatchDir(cfg Config) (Result, error) {
	info, err := os.Stat(cfg.Dir)
	if err != nil {
		return Result{}, fmt.Errorf("stat %s: %w", cfg.Dir, err)
	}
	if !info.IsDir() {
		return Result{}, fmt.Errorf("-dir %q is not a directory; use -file for a single file", cfg.Dir)
	}

	files, err := collectInputFiles(cfg.Dir, cfg.Recursive)
	if err != nil {
		return Result{}, err
	}
	if len(files) == 0 {
		return Result{}, fmt.Errorf("no supported VPN config files (.ovpn, .conf, .wg, .awg) found in %s", cfg.Dir)
	}

	switch cfg.Mode {
	case ModeOneToOne:
		return runOneToOne(cfg, files)
	case ModeManyToOne:
		return runManyToOne(cfg, files)
	default:
		return Result{}, fmt.Errorf("unsupported batch mode %q", cfg.Mode)
	}
}

func runOneToOne(cfg Config, files []string) (Result, error) {
	var res Result
	for _, inPath := range files {
		proxies, err := parser.ParseFile(inPath, "")
		if err != nil {
			if cfg.Strict {
				return res, fmt.Errorf("%s: %w", inPath, err)
			}
			fmt.Fprintf(cfg.Stderr, "warning: skipping %s: %v\n", inPath, err)
			res.Skipped = append(res.Skipped, inPath)
			continue
		}
		dedupeNames(proxies)

		outPath, err := resolveBatchOneToOnePath(cfg.Dir, inPath, cfg.Out)
		if err != nil {
			return res, err
		}
		outName := strings.TrimSuffix(filepath.Base(outPath), filepath.Ext(outPath))

		rendered, err := render.Render(proxies, render.Options{
			TemplatePath: cfg.TemplatePath,
			ProxyGroup:   cfg.ProxyGroup,
			OutputName:   outName,
			AppendGroups: cfg.AppendGroups,
		})
		if err != nil {
			return res, fmt.Errorf("render %s: %w", inPath, err)
		}
		if err := writeOutputFile(outPath, rendered); err != nil {
			return res, err
		}
		res.Outputs = append(res.Outputs, outPath)
	}

	if len(res.Outputs) == 0 {
		return res, fmt.Errorf("no files were converted (%d skipped)", len(res.Skipped))
	}
	return res, nil
}

func runManyToOne(cfg Config, files []string) (Result, error) {
	var (
		res        Result
		allProxies []model.Proxy
	)

	for _, inPath := range files {
		proxies, err := parser.ParseFile(inPath, "")
		if err != nil {
			if cfg.Strict {
				return res, fmt.Errorf("%s: %w", inPath, err)
			}
			fmt.Fprintf(cfg.Stderr, "warning: skipping %s: %v\n", inPath, err)
			res.Skipped = append(res.Skipped, inPath)
			continue
		}
		allProxies = append(allProxies, proxies...)
	}

	if len(allProxies) == 0 {
		return res, fmt.Errorf("no proxies parsed from %s (%d files skipped)", cfg.Dir, len(res.Skipped))
	}
	dedupeNames(allProxies)

	outPath := resolveManyToOneOutputPath(cfg.Dir, cfg.Out)
	outName := strings.TrimSuffix(filepath.Base(outPath), filepath.Ext(outPath))

	rendered, err := render.Render(allProxies, render.Options{
		TemplatePath: cfg.TemplatePath,
		ProxyGroup:   cfg.ProxyGroup,
		OutputName:   outName,
		AppendGroups: cfg.AppendGroups,
	})
	if err != nil {
		return res, err
	}
	if err := writeOutputFile(outPath, rendered); err != nil {
		return res, err
	}
	res.Outputs = []string{outPath}
	return res, nil
}

func collectInputFiles(dir string, recursive bool) ([]string, error) {
	var files []string

	if !recursive {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return nil, fmt.Errorf("read dir %s: %w", dir, err)
		}
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			ext := strings.ToLower(filepath.Ext(entry.Name()))
			if parser.SupportedExtensions[ext] {
				files = append(files, filepath.Join(dir, entry.Name()))
			}
		}
		sort.Strings(files)
		return files, nil
	}

	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(d.Name()))
		if parser.SupportedExtensions[ext] {
			files = append(files, path)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk dir %s: %w", dir, err)
	}
	sort.Strings(files)
	return files, nil
}

func resolveSingleOutputPath(inFile, outFlag string) string {
	base := filepath.Base(inFile)
	stem := strings.TrimSuffix(base, filepath.Ext(base))
	defaultName := stem + ".yaml"

	if outFlag == "" {
		return filepath.Join(filepath.Dir(inFile), defaultName)
	}
	if isDirTarget(outFlag) {
		return filepath.Join(outFlag, defaultName)
	}
	return outFlag
}

func resolveBatchOneToOnePath(rootDir, inFile, outDir string) (string, error) {
	rel, err := filepath.Rel(rootDir, inFile)
	if err != nil {
		return "", fmt.Errorf("relative path for %s: %w", inFile, err)
	}
	stemRel := strings.TrimSuffix(rel, filepath.Ext(rel)) + ".yaml"
	if outDir == "" {
		return filepath.Join(rootDir, stemRel), nil
	}
	return filepath.Join(outDir, stemRel), nil
}

func resolveManyToOneOutputPath(rootDir, outFlag string) string {
	if outFlag == "" {
		return filepath.Join(rootDir, "mihomo.yaml")
	}
	if isDirTarget(outFlag) {
		return filepath.Join(outFlag, "mihomo.yaml")
	}
	return outFlag
}

func isDirTarget(path string) bool {
	if strings.HasSuffix(path, "/") || strings.HasSuffix(path, `\`) {
		return true
	}
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

func writeOutputFile(path string, data []byte) error {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create directory %s: %w", dir, err)
		}
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

func dedupeNames(proxies []model.Proxy) {
	seen := make(map[string]int, len(proxies))
	for i := range proxies {
		base := proxies[i].Name
		if base == "" {
			base = string(proxies[i].Type)
		}
		count := seen[base]
		if count == 0 {
			seen[base] = 1
			proxies[i].Name = base
			continue
		}
		for {
			count++
			candidate := fmt.Sprintf("%s-%d", base, count)
			if seen[candidate] == 0 {
				seen[base] = count
				seen[candidate] = 1
				proxies[i].Name = candidate
				break
			}
		}
	}
}
