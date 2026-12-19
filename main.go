package main

import (
	"os"

	"github.com/Anyrta/portview/internal/cli"
	"github.com/Anyrta/portview/internal/logger"
)

func main() {
	opts, err := cli.ParseArgs(os.Args[1:])
	if err != nil {
		logger.Error(err.Error())
		os.Exit(1)
	}

	if err := cli.Run(opts); err != nil {
		logger.Error(err.Error())
		os.Exit(1)
	}
}
