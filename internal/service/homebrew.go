package service

import (
	"path/filepath"
	"strings"
)

// StableProgram returns the path to record in the LaunchAgent for the prexy
// binary at resolved, a path with its symlinks already resolved.
//
// Homebrew installs each version into its own directory,
// <prefix>/Cellar/prexy/<version>/bin/prexy, and removes it when a newer
// version is installed. It also keeps <prefix>/opt/prexy pointing at the
// installed version. For a binary inside a Cellar, StableProgram returns the
// path through opt, so the LaunchAgent still finds prexy after `brew upgrade`.
// The opt path is used only if it resolves to the same file. Every other
// path is returned unchanged.
func StableProgram(resolved string) string {
	sep := string(filepath.Separator)
	const cellar = "Cellar"
	i := strings.LastIndex(resolved, sep+cellar+sep)
	if i < 0 {
		return resolved
	}
	prefix := resolved[:i]
	// rest is <formula>/<version>/<path inside the keg>.
	rest := strings.SplitN(resolved[i+len(sep+cellar+sep):], sep, 3)
	if len(rest) != 3 || rest[0] == "" || rest[1] == "" || rest[2] == "" {
		return resolved
	}
	stable := filepath.Join(prefix, "opt", rest[0], rest[2])
	if target, err := filepath.EvalSymlinks(stable); err != nil || target != resolved {
		return resolved
	}
	return stable
}
