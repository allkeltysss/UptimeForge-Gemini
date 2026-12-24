package main

import (
	"flag"
	"fmt"
	"time"
)

// The Windows service (service_windows.go; elsewhere systemd or an init
// script runs `launch`):
//
//	uptimeforge-agent service install [agent flags]   # as administrator
//	uptimeforge-agent service uninstall
//	uptimeforge-agent service run [agent flags]       # what the service manager starts
//
// It runs the launcher, so it takes the hub's signed updates.

// serviceArgs are the agent flags the installed service runs with: what the
// flags and the environment gave the installer, since a service sees neither.
// The token is not among them: it is saved in the state dir, which only
// administrators and the service itself may read, while a service's command
// line is open to everyone on the machine.
func (f flags) serviceArgs(stateDir string) []string {
	args := []string{"--hub", *f.hub, "--state-dir", stateDir}
	for _, o := range []struct{ name, value string }{
		{"--nic", *f.nics}, {"--source-ip", *f.src}, {"--deny-types", *f.deny},
	} {
		if o.value != "" {
			args = append(args, o.name, o.value)
		}
	}
	if *f.token == "" && *f.join != "" {
		args = append(args, "--join", *f.join)
	}
	if *f.metrics != defaultMetrics {
		args = append(args, "--metrics", f.metrics.String())
	}
	if *f.insecure {
		args = append(args, "--insecure")
	}
	return args
}

const defaultMetrics = 15 * time.Second

// parseService reads the agent flags of `service install`.
func parseService(args []string) (flags, error) {
	fs := flag.NewFlagSet("service install", flag.ContinueOnError)
	f := agentFlags(fs)
	if err := fs.Parse(args); err != nil {
		return f, err
	}
	if fs.NArg() > 0 {
		return f, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	return f, nil
}
