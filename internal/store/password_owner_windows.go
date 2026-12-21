package store

import "os"

// Windows enforces access to the existing database using the caller's ACL.
func ownsPasswordDatabase(os.FileInfo) bool { return true }
