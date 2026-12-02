package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/Veyal/interseptor/internal/mcp"
)

// mcpToolCountPattern matches prose that states how many MCP tools the binary
// carries: "136-tool MCP server", "136 MCP tools in the binary", "136 tools
// from recon". A bare number is not a claim, so the wording has to attach it to
// tools; "200 status" and "137 flows" are left alone.
var mcpToolCountPattern = regexp.MustCompile(`\b(\d{2,3})[- ](?:MCP |first-party )?tools?\b`)

// toolCountPages are the hand-written pages that state the count. The docs
// reference is generated from the registry and cannot drift; these can.
var toolCountPages = []string{
	filepath.Join(pagesDir, "*.html"),
	filepath.Join(pagesDir, "*.md"),
	"README.md",
}

// registryToolCount is how many tools the MCP server registers.
func registryToolCount() int {
	return len(mcp.New("http://127.0.0.1:1").ToolNames())
}

// validateToolCounts fails when a page states an MCP tool count the registry
// does not have. The site advertised 136 tools while the binary served 137 for
// a release because nothing compared the prose with the registry.
func validateToolCounts(root string, want int) error {
	var stale []string
	for _, pattern := range toolCountPages {
		paths, err := filepath.Glob(filepath.Join(root, pattern))
		if err != nil {
			return err
		}
		sort.Strings(paths)
		for _, path := range paths {
			found, err := staleToolCounts(path, root, want)
			if err != nil {
				return err
			}
			stale = append(stale, found...)
		}
	}
	if len(stale) == 0 {
		return nil
	}
	return fmt.Errorf("stale MCP tool count:\n%s", strings.Join(stale, "\n"))
}

// staleToolCounts reports every count claim in one file that is not want.
func staleToolCounts(path, root string, want int) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	rel, err := filepath.Rel(root, path)
	if err != nil {
		rel = path
	}
	rel = filepath.ToSlash(rel)
	var stale []string
	for i, line := range strings.Split(string(data), "\n") {
		for _, match := range mcpToolCountPattern.FindAllStringSubmatch(line, -1) {
			got, err := strconv.Atoi(match[1])
			if err != nil || got == want {
				continue
			}
			stale = append(stale, fmt.Sprintf("%s:%d: says %d tools, registry has %d", rel, i+1, got, want))
		}
	}
	return stale, nil
}
