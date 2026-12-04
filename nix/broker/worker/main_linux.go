package main

import (
	"fmt"
	"os"
)

func main() {
	if len(os.Args) < 2 || len(os.Args) > 3 {
		fmt.Fprintln(os.Stderr, "usage: tpm-key-broker USER [LEGACY_INFO]")
		os.Exit(1)
	}
	var legacyInfo []byte
	if len(os.Args) == 3 {
		legacyInfo = []byte(os.Args[2])
	}
	if err := serve(os.Args[1], legacyInfo); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
