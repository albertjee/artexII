//go:build !windows

package server

import "path/filepath"

// realPath returns path with every symbolic link followed.
func realPath(path string) (string, error) { return filepath.EvalSymlinks(path) }
