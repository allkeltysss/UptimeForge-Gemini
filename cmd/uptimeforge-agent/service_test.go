package main

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// A service sees neither the installer's flags nor its environment, so what
// they said goes into its arguments, except the token: those are readable by
// everyone on the machine.
func TestServiceArgs(t *testing.T) {
	for _, k := range []string{"UF_HUB", "UF_TOKEN", "UF_JOIN", "UF_NIC", "UF_SOURCE_IP", "UF_DENY_TYPES", "UF_INSECURE", "UF_METRICS_INTERVAL"} {
		t.Setenv(k, "")
	}
	t.Setenv("UF_HUB", "https://hub.example.com")
	for _, tc := range []struct{ in, want string }{
		{"--token SECRET", "--hub https://hub.example.com --state-dir S"},
		{"--token SECRET --join CODE", "--hub https://hub.example.com --state-dir S"},
		{"--join CODE --metrics 0", "--hub https://hub.example.com --state-dir S --join CODE --metrics 0s"},
		{"--hub http://h --token SECRET --insecure --deny-types docker --nic eth0 --source-ip off",
			"--hub http://h --state-dir S --nic eth0 --source-ip off --deny-types docker --insecure"},
	} {
		f, err := parseService(strings.Fields(tc.in))
		if err != nil {
			t.Fatal(err)
		}
		got := f.serviceArgs("S")
		if !slices.Equal(got, strings.Fields(tc.want)) {
			t.Errorf("%s:\n got %q\nwant %q", tc.in, got, tc.want)
		}
	}
	if _, err := parseService([]string{"stray"}); err == nil {
		t.Error("a stray argument was accepted")
	}
}

func TestLogFileRotates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.log")
	for run := range 2 { // the second run appends to the first one's log
		l, err := openLog(path, 100)
		if err != nil {
			t.Fatal(err)
		}
		for range 10 {
			if n, err := l.Write(bytes.Repeat([]byte{'a' + byte(run)}, 30)); n != 30 || err != nil {
				t.Fatal(n, err)
			}
		}
		l.Close()
	}
	cur, _ := os.ReadFile(path)
	old, _ := os.ReadFile(path + ".1")
	if string(cur) != strings.Repeat("b", 60) || string(old) != strings.Repeat("b", 90) {
		t.Fatalf("log %q, old log %q", cur, old)
	}
}
