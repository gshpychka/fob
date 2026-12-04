package main

import (
	"errors"
	"fmt"
	"os"
)

func main() {
	var err error
	switch {
	case len(os.Args) == 2 && os.Args[1] == "--version":
		fmt.Println("fob-tpm+fob-broker.1")
	case len(os.Args) == 3 && os.Args[1] == "serve":
		err = serve(os.Args[2])
	case len(os.Args) == 2 && (os.Args[1] == "--fob-generate" || os.Args[1] == "--fob-decrypt"):
		auth := os.NewFile(3, "fob-authorization")
		if auth == nil {
			err = errors.New("missing authorization descriptor")
			break
		}
		err = runClient(os.Args[1], auth, os.Stdin, os.Stdout, brokerRequest)
		auth.Close()
	default:
		err = errors.New("usage: fob-tpm {--fob-generate|--fob-decrypt|--version|serve USER}")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "fob-tpm:", err)
		var code brokerFailure
		if errors.As(err, &code) {
			os.Exit(int(code))
		}
		os.Exit(1)
	}
}
