//go:build unix

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// go list expands directory embeds recursively and also finds ignored
// files compiled into packages. Include packages from local replacements
// inside this checkout. Module caches and the toolchain remain trusted.
func buildFiles(ctx context.Context, env []string) ([]string, error) {
	root, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, "go", "list", "-buildvcs=false", "-deps", "-test",
		"-json=Dir,GoFiles,CgoFiles,TestGoFiles,XTestGoFiles,CFiles,CXXFiles,HFiles,SFiles,SysoFiles,EmbedFiles,TestEmbedFiles,XTestEmbedFiles", "./...")
	cmd.Env = env
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(out))
	var files []string
	for {
		var pkg struct {
			Dir                                                                                                                                    string
			GoFiles, CgoFiles, TestGoFiles, XTestGoFiles, CFiles, CXXFiles, HFiles, SFiles, SysoFiles, EmbedFiles, TestEmbedFiles, XTestEmbedFiles []string
		}
		if err := dec.Decode(&pkg); err == io.EOF {
			break
		} else if err != nil {
			return nil, err
		}
		dir, err := filepath.Rel(root, pkg.Dir)
		if err != nil || !filepath.IsLocal(dir) {
			continue
		}
		for _, group := range [][]string{pkg.GoFiles, pkg.CgoFiles, pkg.TestGoFiles, pkg.XTestGoFiles, pkg.CFiles, pkg.CXXFiles, pkg.HFiles, pkg.SFiles, pkg.SysoFiles, pkg.EmbedFiles, pkg.TestEmbedFiles, pkg.XTestEmbedFiles} {
			for _, f := range group {
				// Synthesized test mains are absolute paths in the Go build cache.
				if filepath.IsAbs(f) {
					continue
				}
				if !filepath.IsLocal(f) {
					return nil, errCoverage
				}
				files = append(files, filepath.Join(dir, f))
			}
		}
	}
	if len(files) == 0 {
		return nil, errCoverage
	}
	return files, nil
}

// A hash of the executing program alone does not bind it to these sources.
// Rebuild independently when making and replaying a plan.
func (p coveragePlan) rebuilt(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	dir, err := os.MkdirTemp("", "pgtest-build-")
	if err != nil {
		return false
	}
	defer func() { _ = os.Remove(dir) }()
	binary := filepath.Join(dir, "pgtest")
	defer func() { _ = os.Remove(binary) }()
	cmd := exec.CommandContext(ctx, "go", "build", "-buildvcs=false", "-o", binary, "./devtools/pgtest/cmd/pgtest")
	cmd.Env = privateEnv(os.Environ())
	if cmd.Run() != nil {
		return false
	}
	raw, err := os.ReadFile(binary)
	return err == nil && digest(raw) == p.Runner
}

func revision(ref string) (string, string, error) {
	raw, err := exec.Command("git", "rev-parse", ref, ref+"^{tree}").Output()
	fields := strings.Fields(string(raw))
	if err != nil || len(fields) != 2 || len(fields[0]) != 40 || len(fields[1]) != 40 {
		return "", "", errCoverage
	}
	return fields[0], fields[1], nil
}

func (p coveragePlan) sameRevision(id coveragePlan) bool {
	if p.Head == id.Head && p.Tree == id.Tree {
		return true
	}
	// A frozen worktree may have been committed once since validation.
	// Its content hash must still match, with no local changes.
	parent, tree, err := revision("HEAD^")
	if err != nil || p.Head != parent || p.Tree != tree {
		return false
	}
	status, err := exec.Command("git", "status", "--porcelain", "-uall").Output()
	return err == nil && len(status) == 0
}
