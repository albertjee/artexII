package intercept

import (
	"path/filepath"
	"strings"
	"unicode"
)

const unknownReviewDirectory = "the execution directory is unknown; the relative script path cannot be resolved"

func windowsReviewDrive(path string) bool {
	return len(path) >= 2 && path[1] == ':' &&
		(path[0] >= 'A' && path[0] <= 'Z' || path[0] >= 'a' && path[0] <= 'z')
}

func windowsReviewSeparator(b byte) bool {
	return b == '\\' || b == '/'
}

// Network paths are not accepted: opening one contacts its server.
func windowsReviewAbsolute(path string) bool {
	return windowsReviewDrive(path) && len(path) >= 3 && windowsReviewSeparator(path[2])
}

func validWindowsReviewPath(path string) bool {
	if windowsReviewDrive(path) {
		path = path[2:]
	}
	// Windows APIs drop a trailing dot or space that PowerShell may keep.
	for _, name := range strings.FieldsFunc(path, func(r rune) bool { return r == '\\' || r == '/' }) {
		if name != "." && name != ".." && strings.TrimRight(name, ". ") != name {
			return false
		}
	}
	return strings.IndexFunc(path, func(r rune) bool {
		return unicode.IsControl(r) || strings.ContainsRune("<>:\"|?*", r)
	}) < 0
}

// Resolve only forms that identify a Windows filesystem path without consulting
// the process directory, PowerShell providers, or a per-drive working directory.
func resolveWindowsReviewPath(dir, path string) (resolved, problem string) {
	if path == "" || !validWindowsReviewPath(path) {
		return "", "cannot resolve the script path as a Windows filesystem path"
	}
	if windowsReviewAbsolute(path) {
		return filepath.Clean(path), ""
	}
	if windowsReviewDrive(path) {
		return "", "cannot resolve the drive-relative script path"
	}
	if windowsReviewSeparator(path[0]) {
		if len(path) > 1 && windowsReviewSeparator(path[1]) {
			return "", "cannot resolve the UNC script path"
		}
		if !windowsReviewDrive(dir) || !windowsReviewAbsolute(dir) || !validWindowsReviewPath(dir) {
			return "", "cannot resolve the root-relative script path without a known drive letter"
		}
		return filepath.Clean(dir[:2] + "\\" + path[1:]), ""
	}
	if !windowsReviewAbsolute(dir) || !validWindowsReviewPath(dir) {
		return "", unknownReviewDirectory
	}
	return filepath.Join(dir, path), ""
}

// A nested POSIX shell only shares the confirmed local Windows directory.
// Absolute paths, backslashes, and drive syntax may have shell-specific meanings.
func resolveNestedWindowsReviewPath(dir, path string) (resolved, problem string) {
	if path == "" || path[0] == '/' || strings.ContainsAny(path, ":\\") {
		return "", "cannot establish the Windows filesystem path used by the nested Shell command"
	}
	if !windowsReviewDrive(dir) || !windowsReviewAbsolute(dir) {
		return "", unknownReviewDirectory
	}
	return resolveWindowsReviewPath(dir, path)
}
