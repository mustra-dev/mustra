package main

import (
	"io"
	"os"
)

// Run by hand, the agent logs to the console. As a service it keeps a file of
// its own (serviceLog).
func standardOutput() io.Writer { return os.Stdout }

func removeOldLog() {}
