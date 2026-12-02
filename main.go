package main

import (
	"flag"
	"fmt"
	"os"

	"vpnyaml/internal/app"
	"vpnyaml/internal/render"
)

func main() {
	var (
		filePath     = flag.String("file", "", "Path to a single input config file (.ovpn, .conf, .wg, .awg)")
		dirPath      = flag.String("dir", "", "Path to a folder containing input config files for batch processing")
		modeRaw      = flag.String("mode", "one-to-one", "Batch mode for -dir: one-to-one (1:1) or many-to-one (m:1)")
		outPath      = flag.String("out", "", "Output .yaml file (for -file or many-to-one) or output directory (for one-to-one)")
		templatePath = flag.String("template", "", "Path to a custom YAML or Go text/template file (uses built-in template if omitted)")
		proxyName    = flag.String("name", "", "Override proxy name in -file mode")
		proxyGroup   = flag.String("proxy-group", "PROXY", "Primary proxy-group name used by the built-in template")
		recursive    = flag.Bool("recursive", false, "Recursively scan subdirectories when using -dir")
		strict       = flag.Bool("strict", false, "Fail batch run on first invalid/unsupported file instead of skipping")
		appendGroups = flag.Bool("append-groups", true, "When using a plain YAML custom template, also append proxy names into proxy-groups")
		dumpTemplate = flag.Bool("dump-template", false, "Print the built-in base template to stdout and exit")
	)

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "vpnyaml - Convert OpenVPN, WireGuard, and AmneziaWG (1.0-3.1) configs to mihomo (PrizrakCore) YAML.\n\n")
		fmt.Fprintf(os.Stderr, "Usage:\n")
		fmt.Fprintf(os.Stderr, "  vpnyaml -file <config> [-out <output.yaml>] [-template <custom.yaml>]\n")
		fmt.Fprintf(os.Stderr, "  vpnyaml -dir <folder> [-mode one-to-one|many-to-one] [-out <dir|output.yaml>] [-recursive]\n\n")
		fmt.Fprintf(os.Stderr, "Flags:\n")
		flag.PrintDefaults()
	}

	flag.Parse()

	if *dumpTemplate {
		fmt.Print(render.BuiltinTemplate())
		return
	}

	mode, err := app.ParseBatchMode(*modeRaw)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(2)
	}

	res, err := app.Run(app.Config{
		File:         *filePath,
		Dir:          *dirPath,
		Out:          *outPath,
		TemplatePath: *templatePath,
		Mode:         mode,
		Recursive:    *recursive,
		Strict:       *strict,
		Name:         *proxyName,
		ProxyGroup:   *proxyGroup,
		AppendGroups: *appendGroups,
		Stderr:       os.Stderr,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	for _, out := range res.Outputs {
		fmt.Printf("wrote %s\n", out)
	}
	if len(res.Skipped) > 0 {
		fmt.Fprintf(os.Stderr, "skipped %d file(s)\n", len(res.Skipped))
	}
}
