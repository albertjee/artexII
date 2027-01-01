package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// ensureTmpDir builds and creates a per-task or per-session private temporary
// directory (<root>/.tmp) so local-mode tools never share the host /tmp.
func ensureTmpDir(root string) string {
	dir := filepath.Join(root, ".tmp")
	_ = os.MkdirAll(dir, 0o755)
	return dir
}

// wrapLocalFileTools confines built-in filesystem tools to hostRoot in local
// mode so Task A cannot read Task B's files, temp artifacts, or host /tmp via
// path traversal or symlink escapes.
func wrapLocalFileTools(tools []actool.CoreTool, hostRoot, defaultSubdir string) []actool.CoreTool {
	cleanRoot := filepath.Clean(hostRoot)
	out := make([]actool.CoreTool, len(tools))
	for i, t := range tools {
		switch t.Name() {
		case "Read", "Write", "Edit", "MultiEdit", "LS", "Glob", "Grep":
			out[i] = &confinedFileTool{
				CoreTool:      t,
				hostRoot:      cleanRoot,
				defaultSubdir: defaultSubdir,
			}
		default:
			out[i] = t
		}
	}
	return out
}

type confinedFileTool struct {
	actool.CoreTool
	hostRoot      string
	defaultSubdir string
}

func (c *confinedFileTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	rewritten, err := c.checkAndRewriteInput(in)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return c.CoreTool.Call(ctx, rewritten, c.confineOutputDir(tc))
}

// confineOutputDir stops oversized output from being saved outside the
// workspace: if the output directory leads out of it, the output is cut short.
func (c *confinedFileTool) confineOutputDir(tc *actool.ToolContext) *actool.ToolContext {
	if tc == nil || tc.OutputDir == "" {
		return tc
	}
	// Absolute first: resolveConfinedPath reads a relative path from the root.
	if dir, err := filepath.Abs(tc.OutputDir); err == nil {
		if _, ok := resolveConfinedPath(c.hostRoot, "", dir); ok {
			return tc
		}
	}
	confined := *tc
	confined.OutputDir = ""
	return &confined
}

func (c *confinedFileTool) checkAndRewriteInput(in json.RawMessage) (json.RawMessage, error) {
	m := map[string]any{}
	if len(bytes.TrimSpace(in)) > 0 {
		if err := json.Unmarshal(in, &m); err != nil {
			return nil, fmt.Errorf("invalid tool arguments: %w", err)
		}
	}
	if m == nil { // the arguments were "null"
		m = map[string]any{}
	}
	name := c.Name()
	defaultToRunDir(m, name)
	seenCanon := map[string]bool{}
	rewrites := map[string]struct {
		canon string
		val   string
	}{}
	for k, raw := range m {
		var canon string
		switch {
		case strings.EqualFold(k, "file_path"):
			canon = "file_path"
		case strings.EqualFold(k, "path"):
			canon = "path"
		default:
			continue
		}
		if seenCanon[canon] {
			return nil, fmt.Errorf("duplicate %s parameter", canon)
		}
		seenCanon[canon] = true
		if raw == nil {
			continue
		}
		strVal, ok := raw.(string)
		if !ok {
			return nil, fmt.Errorf("%s must be a string", canon)
		}
		resolved, allowed := resolveConfinedPath(c.hostRoot, c.defaultSubdir, strVal)
		if !allowed {
			return nil, fmt.Errorf("path %q is outside task workspace (%s)", strVal, c.hostRoot)
		}
		if name == "Grep" {
			if link := fileLinkLeadingOutside(c.hostRoot, resolved); link != "" {
				return nil, fmt.Errorf("cannot search: %q links to a file outside task workspace (%s); remove the link or search a narrower path", link, c.hostRoot)
			}
		}
		rewrites[k] = struct {
			canon string
			val   string
		}{canon: canon, val: resolved}
	}
	for origKey, rw := range rewrites {
		if origKey != rw.canon {
			delete(m, origKey)
		}
		m[rw.canon] = rw.val
	}
	out, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("encode tool arguments: %w", err)
	}
	return out, nil
}

// defaultToRunDir replaces a missing or blank path argument with ".", so that the
// directory a tool would fall back to is checked like any other path.
func defaultToRunDir(m map[string]any, tool string) {
	want := "file_path"
	if tool == "LS" || tool == "Glob" || tool == "Grep" {
		want = "path"
	}
	found := false
	for k, raw := range m {
		if !strings.EqualFold(k, want) {
			continue
		}
		if s, ok := raw.(string); raw == nil || ok && strings.TrimSpace(s) == "" {
			delete(m, k)
		} else {
			found = true
		}
	}
	if !found {
		m[want] = "."
	}
}

// resolveConfinedPath resolves rawPath relative to hostRoot/defaultSubdir (if
// relative) or directly (if absolute), and verifies the resulting path stays
// within hostRoot.
func resolveConfinedPath(hostRoot, defaultSubdir, rawPath string) (string, bool) {
	candidate := strings.TrimSpace(rawPath)
	if !filepath.IsAbs(candidate) && strings.TrimSpace(defaultSubdir) != "" {
		candidate = filepath.Join(defaultSubdir, candidate)
	}
	return ResolveWorkspacePath(hostRoot, candidate)
}

// ResolveWorkspacePath follows every symlink and junction on path, which may not
// exist yet, and reports whether the result stays within root. A relative path is
// read from root.
func ResolveWorkspacePath(root, path string) (string, bool) {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", false
	}
	realRoot, err := evalPathWithTail(absRoot)
	if err != nil {
		return "", false
	}
	if !filepath.IsAbs(path) {
		path = filepath.Join(absRoot, path)
	}
	absCand, err := filepath.Abs(path)
	if err != nil {
		return "", false
	}
	realCand, err := evalPathWithTail(absCand)
	if err != nil {
		return "", false
	}
	rel, err := filepath.Rel(realRoot, realCand)
	if err != nil {
		return "", false
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	return realCand, true
}

const maxSymlinkHops = 40

// evalPathWithTail follows every symlink and Windows junction on p and
// re-attaches the trailing components that do not exist yet.
// filepath.EvalSymlinks does not follow junctions.
func evalPathWithTail(p string) (string, error) {
	cur := filepath.Clean(p)
	for hops := 0; hops <= maxSymlinkHops; hops++ {
		next, followed, err := followFirstLink(cur)
		if err != nil || !followed {
			return next, err
		}
		cur = next
	}
	return "", fmt.Errorf("too many symlink hops resolving %q", p)
}

// followFirstLink walks the clean absolute path p one component at a time. At
// the first link it returns p with that link replaced by its target and true.
// Without a link it returns the path and false.
func followFirstLink(p string) (string, bool, error) {
	volume := filepath.VolumeName(p)
	cur := volume + string(filepath.Separator)
	parts := strings.Split(strings.TrimPrefix(p[len(volume):], string(filepath.Separator)), string(filepath.Separator))
	for i, part := range parts {
		next := filepath.Join(cur, part)
		info, err := os.Lstat(next)
		if os.IsNotExist(err) {
			return filepath.Join(normalizeName(cur), filepath.Join(parts[i:]...)), false, nil
		}
		if err != nil {
			return "", false, err
		}
		// Windows reports a junction as irregular, not as a symlink.
		if info.Mode()&(os.ModeSymlink|os.ModeIrregular) == 0 {
			cur = next
			continue
		}
		target, err := os.Readlink(next)
		if err != nil {
			// A directory with some other kind of reparse point, such as a
			// cloud folder, is not a link.
			if info.IsDir() {
				cur = next
				continue
			}
			return "", false, err
		}
		if !filepath.IsAbs(target) {
			if target != "" && os.IsPathSeparator(target[0]) {
				target = volume + target
			} else {
				target = filepath.Join(cur, target)
			}
		}
		return filepath.Join(target, filepath.Join(parts[i+1:]...)), true, nil
	}
	return normalizeName(cur), false, nil
}

// normalizeName gives a link-free path the spelling the system uses for it (on
// Windows: long names and the on-disk letter case).
func normalizeName(p string) string {
	if real, err := filepath.EvalSymlinks(p); err == nil {
		return real
	}
	return p
}

// fileLinkLeadingOutside returns a symlink below dir that Grep would read
// although it leads out of the workspace, or "". Without ripgrep, Grep opens
// file symlinks. It skips the same directories and binary files as Grep.
func fileLinkLeadingOutside(root, dir string) string {
	found := ""
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() && (d.Name() == ".git" || d.Name() == "node_modules" || d.Name() == "vendor") {
			return filepath.SkipDir
		}
		if d.Type()&fs.ModeSymlink == 0 {
			return nil
		}
		if _, ok := resolveConfinedPath(root, "", p); ok || !isTextFile(p) {
			return nil
		}
		found = p
		return filepath.SkipAll
	})
	return found
}

func isTextFile(p string) bool {
	if info, err := os.Stat(p); err != nil || !info.Mode().IsRegular() {
		return false
	}
	f, err := os.Open(p)
	if err != nil {
		return false
	}
	defer f.Close()
	head, err := io.ReadAll(io.LimitReader(f, 8000))
	return err == nil && bytes.IndexByte(head, 0) < 0
}
