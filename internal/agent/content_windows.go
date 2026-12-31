package agent

import "os"

// openNoWait opens a file for reading. A pipe is not a file in a folder here.
func openNoWait(path string) (*os.File, error) { return os.Open(path) }
