// Command net-dpi-emulator audits saved MyVPN configurations without starting a tunnel.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"net-dpi-emulator/internal/myvpnaudit"
	"net-dpi-emulator/internal/scenarios"
	"net-dpi-emulator/internal/sim"
)

type input struct {
	name, state, config, launch, lists string
}

func snapshot(name, dir string) input {
	return input{name, filepath.Join(dir, "app-state.json"), filepath.Join(dir, "active-config.json"),
		filepath.Join(dir, "dpi", "last-launch.json"), filepath.Join(dir, "dpi", "lists")}
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

// Use the packaged client name in process rules. Older snapshots may have no EXE.
func auditClient(dir string) string {
	for _, name := range []string{"DeffronConnect.exe", "DeffronVPN.exe", "myvpn.exe"} {
		if info, err := os.Stat(filepath.Join(dir, name)); err == nil && info.Mode().IsRegular() {
			return name
		}
	}
	return "DeffronConnect.exe"
}

func run(args []string, out, stderr io.Writer) int {
	flags := flag.NewFlagSet("net-dpi-emulator", flag.ContinueOnError)
	flags.SetOutput(stderr)
	root := flags.String("myvpn", filepath.Join("..", "windows"), "MyVPN installation or project")
	var files input
	flags.StringVar(&files.state, "state", "", "optional app-state.json")
	flags.StringVar(&files.config, "config", "", "optional active-config.json")
	flags.StringVar(&files.launch, "launch", "", "optional last-launch.json")
	flags.StringVar(&files.lists, "lists", "", "optional DPI lists folder")
	suite := flags.String("matrix", "", "directory created by dryrun-export --matrix")
	core := flags.String("sing-box", "", "sing-box executable (default: MyVPN/bin/sing-box.exe)")
	scan := flags.Bool("scan-strategies", true, "include static strategy inventory in a single text audit")
	strict := flags.Bool("strict", false, "return 1 if any simulated expectation fails")
	machine := flags.Bool("json", false, "print one shareable JSON report without raw logs/paths")
	host := sim.DefaultUserPCTopology()
	flags.BoolVar(&host.TCPTimestampsEnabled, "tcp-timestamps", false, "simulate TCP timestamps")
	flags.BoolVar(&host.ISPSupportsIPv6, "isp-ipv6", false, "simulate native IPv6")
	flags.IntVar(&host.PhysicalIfIdx, "physical-if-index", 0, "expected physical adapter index (0: infer from manifest)")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 || host.PhysicalIfIdx < 0 || (*suite != "" && files != (input{})) {
		fmt.Fprintln(stderr, "Invalid arguments. Use --matrix separately from snapshot paths.")
		return 2
	}
	base, err := filepath.Abs(*root)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if *core == "" {
		*core = filepath.Join(base, "bin", "sing-box.exe")
	}
	zapret := filepath.Join(base, "bin", "zapret")
	var inputs []input
	if *suite != "" {
		for _, name := range []string{"hybrid", "youtube", "direct-ru", "global", "whitelist", "custom", "openvpn"} {
			inputs = append(inputs, snapshot(name, filepath.Join(*suite, name)))
		}
	} else {
		files.name = "snapshot"
		if files.config == "" {
			files.config = filepath.Join(base, "data", "runtime", "active-config.json")
		}
		if files.state == "" {
			files.state = filepath.Join(base, "data", "app-state.json")
		}
		cfgDir := filepath.Dir(files.config)
		if files.launch == "" {
			files.launch = filepath.Join(cfgDir, "dpi", "last-launch.json")
		}
		if files.lists == "" {
			files.lists = filepath.Join(cfgDir, "dpi", "lists")
		}
		inputs = []input{files}
		if *scan && !*machine {
			printStrategyMatrix(out, zapret, host.TCPTimestampsEnabled)
		}
	}
	client := auditClient(base)
	result := report{Schema: 1, IPv6: host.ISPSupportsIPv6, Timestamps: host.TCPTimestampsEnabled}
	for _, f := range inputs {
		item := auditCase{Name: f.name, Issues: []string{}, Flows: []flowResult{}}
		snap, err := myvpnaudit.LoadFromPaths(f.state, f.config, f.launch, f.lists, zapret, *core, host)
		if err != nil {
			item.Error = errorCode(err)
			if !*machine {
				fmt.Fprintf(stderr, "%s: %s (%v)\n", f.name, item.Error, err)
			}
		} else {
			hostForCase := host
			hostForCase.PhysicalIfIdx = snap.PhysicalIfIdx
			if f.name == "openvpn" {
				hostForCase.OpenVPNRoutes = []string{"10.42.0.0/16"}
			}
			item.PhysicalIndex = snap.PhysicalIfIdx
			item.DPI = snap.Winws.Enabled
			item.FilterIndex = snap.Winws.FilterIfIdx
			item.Checked = true
			for _, s := range snap.Issues {
				item.Issues = append(item.Issues, issueCode(s))
			}
			eng := sim.Engine{Host: hostForCase, SingBox: snap.SingBox, Winws: snap.Winws}
			flows := scenarios.BuildAuditSuite(scenarios.OptionsFromSnapshot(snap), client)
			if f.name == "openvpn" {
				flows = append(flows, scenarios.CorporateFlows()...)
			}
			if !*machine {
				fmt.Fprintf(out, "\n[%s] sing-box check OK · DPI=%t · NIC=%d · filter=%d\n", f.name, item.DPI, item.PhysicalIndex, item.FilterIndex)
				for _, s := range snap.Issues {
					fmt.Fprintln(out, "  [FAIL]", s)
				}
			}
			for _, flow := range flows {
				tr := eng.TraceFlow(flow)
				pass, details := scenarios.EvaluateVerdict(tr)
				row := summarize(tr, pass)
				item.Flows = append(item.Flows, row)
				if !*machine {
					label := "FAIL"
					if pass {
						label = "PASS"
					}
					source := fmt.Sprintf("IPv%d", row.IP)
					if row.IP == 0 {
						source = "CONNECT по имени"
					}
					if row.DNS != "" {
						source = "DNS=" + row.DNS + " " + source
					}
					fmt.Fprintf(out, "  [%s] %s\n         %s %s -> %s · %s\n", label, row.Name, source, row.Rule, row.Outbound, details)
					for _, w := range row.Warnings {
						fmt.Fprintln(out, "         [WARN]", w)
					}
				}
			}
		}
		result.add(item)
	}
	if *machine {
		if err := json.NewEncoder(out).Encode(result); err != nil {
			return 2
		}
	} else {
		fmt.Fprintf(out, "\nOffline model: %d passed, %d failed, %d snapshot issues, %d incomplete. No live connection tested.\n", result.Passed, result.Failed, result.Issues, result.Errors)
	}
	if result.Errors > 0 {
		return 2
	}
	if *strict && (result.Failed > 0 || result.Issues > 0) {
		return 1
	}
	return 0
}

func printStrategyMatrix(w io.Writer, dir string, ts bool) {
	reps, err := myvpnaudit.ScanAllStrategies(dir)
	if err != nil {
		fmt.Fprintln(w, "Strategy inventory unavailable:", err)
		return
	}
	fmt.Fprintf(w, "Static inventory: %d profiles · TCP timestamps=%t\n", len(reps), ts)
	for _, r := range reps {
		status := "—"
		if r.UsesFoolingTS && !ts {
			status = "requires TCP timestamps"
		}
		fmt.Fprintf(w, "  %-32s %s\n", r.ID, status)
	}
}
