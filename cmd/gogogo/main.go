package main

import (
	"errors"
	"flag"
	"fmt"
	"os"

	"gogogo/internal/cli"
)

func main() {
	if err := cli.Run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, "gogogo:", err)
		os.Exit(1)
	}
}
