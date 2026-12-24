//go:build !windows

package main

import (
	"fmt"
	"os"
)

func service([]string) int {
	fmt.Fprintln(os.Stderr, "service is for Windows; here install the agent with the hub's install.sh")
	return 2
}
