package agent

import "os"

// onlyOurs: the cache is in the service account's own profile there.
func onlyOurs(os.FileInfo) bool { return true }
