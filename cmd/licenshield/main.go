package main

import (
	"fmt"
	"os"
)

const (
	AppName    = "licenshield"
	AppVersion = "0.1.0"
)

func main() {
	if len(os.Args) > 1 && (os.Args[1] == "--version" || os.Args[1] == "-v") {
		fmt.Printf("%s v%s — Multi-Ecosystem Dependency License Auditor\n", AppName, AppVersion)
		return
	}

	fmt.Println("licenshield: Multi-ecosystem dependency license auditor and SPDX compliance checker")
}
