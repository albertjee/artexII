package server

import (
	"os"
	"strings"

	"golang.org/x/sys/windows"
)

// realPath returns the path of the file that opening path reaches, with every
// symbolic link and junction followed. filepath.EvalSymlinks fails below a
// junction.
func realPath(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetFinalPathNameByHandle(windows.Handle(f.Fd()), &buf[0], uint32(len(buf)), 0)
	if err != nil {
		return "", &os.PathError{Op: "GetFinalPathNameByHandle", Path: path, Err: err}
	}
	name := windows.UTF16ToString(buf[:n])
	if share, ok := strings.CutPrefix(name, `\\?\UNC\`); ok {
		return `\\` + share, nil
	}
	return strings.TrimPrefix(name, `\\?\`), nil
}
