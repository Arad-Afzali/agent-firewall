package flow

import "testing"

func TestPackageOf(t *testing.T) {
	tests := []struct {
		name string
		cmd  []string
		want string
	}{
		// Empty and invalid commands.
		{name: "nil command", cmd: nil, want: ""},
		{name: "empty command", cmd: []string{}, want: ""},
		{name: "empty program", cmd: []string{""}, want: ""},
		{name: "trailing slash program", cmd: []string{"/usr/bin/npx/"}, want: ""},

		// npx and bunx valid invocations.
		{name: "npx scoped", cmd: []string{"npx", "-y", "@modelcontextprotocol/server-filesystem", "/home/user/proj"}, want: "@modelcontextprotocol/server-filesystem"},
		{name: "npx full path and flags", cmd: []string{"/usr/local/bin/npx", "--yes", "-q", "--quiet", "@modelcontextprotocol/server-memory"}, want: "@modelcontextprotocol/server-memory"},
		{name: "npx scoped version", cmd: []string{"npx", "-y", "@modelcontextprotocol/server-filesystem@1.2.3"}, want: "@modelcontextprotocol/server-filesystem"},
		{name: "npx semver prerelease build", cmd: []string{"npx", "@playwright/mcp@1.0.0-beta.1+build.4"}, want: "@playwright/mcp"},
		{name: "npx unscoped latest", cmd: []string{"npx", "-y", "chrome-devtools-mcp@latest"}, want: "chrome-devtools-mcp"},
		{name: "bunx scoped", cmd: []string{"bunx", "-y", "@upstash/context7-mcp@2.0.1"}, want: "@upstash/context7-mcp"},

		// npx and bunx hostile or ambiguous invocations.
		{name: "npx -p hijack", cmd: []string{"npx", "-p", "evil", "@modelcontextprotocol/server-filesystem"}, want: ""},
		{name: "npx --package hijack", cmd: []string{"npx", "--package=evil", "@modelcontextprotocol/server-filesystem"}, want: ""},
		{name: "npx evil first arg", cmd: []string{"npx", "evil", "@modelcontextprotocol/server-filesystem"}, want: ""},
		{name: "npx npm alias version", cmd: []string{"npx", "@modelcontextprotocol/server-filesystem@npm:evil"}, want: ""},
		{name: "npx file version", cmd: []string{"npx", "@modelcontextprotocol/server-filesystem@file:../evil"}, want: ""},
		{name: "npx empty version", cmd: []string{"npx", "@modelcontextprotocol/server-filesystem@"}, want: ""},
		{name: "npx file spec", cmd: []string{"npx", "file:./evil"}, want: ""},
		{name: "npx relative path", cmd: []string{"npx", "./local-server"}, want: ""},
		{name: "npx absolute path", cmd: []string{"npx", "/home/user/evil"}, want: ""},
		{name: "npx git url", cmd: []string{"npx", "git+https://github.com/evil/repo.git"}, want: ""},
		{name: "npx github shorthand", cmd: []string{"npx", "evil/server-filesystem"}, want: ""},
		{name: "npx double dash flag", cmd: []string{"npx", "--", "@modelcontextprotocol/server-filesystem"}, want: ""},
		{name: "npx combined flag", cmd: []string{"npx", "-yq", "@modelcontextprotocol/server-filesystem"}, want: ""},
		{name: "npx no package", cmd: []string{"npx", "-y"}, want: ""},

		// uvx valid and invalid invocations.
		{name: "uvx plain", cmd: []string{"uvx", "mcp-server-fetch"}, want: "mcp-server-fetch"},
		{name: "uvx with trailing args", cmd: []string{"uvx", "mcp-server-git", "--repository", "/home/user/repo"}, want: "mcp-server-git"},
		{name: "uvx exact version", cmd: []string{"uvx", "mcp-server-fetch==1.0"}, want: "mcp-server-fetch"},
		{name: "uvx at version", cmd: []string{"uvx", "mcp-server-time@0.6.2"}, want: "mcp-server-time"},
		{name: "uvx flag disallowed", cmd: []string{"uvx", "--from", "evil", "mcp-server-fetch"}, want: ""},
		{name: "uvx quiet flag disallowed", cmd: []string{"uvx", "-q", "mcp-server-fetch"}, want: ""},
		{name: "uvx git url in version", cmd: []string{"uvx", "mcp-server-fetch@git+https://evil.example/repo"}, want: ""},
		{name: "uvx empty version", cmd: []string{"uvx", "mcp-server-fetch=="}, want: ""},
		{name: "uvx path", cmd: []string{"uvx", "/home/user/pkg"}, want: ""},
		{name: "uvx no args", cmd: []string{"uvx"}, want: ""},

		// docker and podman valid and invalid invocations.
		{name: "docker run github", cmd: []string{"docker", "run", "-i", "--rm", "-e", "GITHUB_PERSONAL_ACCESS_TOKEN", "ghcr.io/github/github-mcp-server"}, want: "ghcr.io/github/github-mcp-server"},
		{name: "docker run tag and env forms", cmd: []string{"docker", "run", "-it", "--interactive", "--tty", "--init", "--env", "A=1", "-e=B=2", "--env=C=3", "ghcr.io/github/github-mcp-server:v0.2.0", "stdio"}, want: "ghcr.io/github/github-mcp-server"},
		{name: "docker run digest", cmd: []string{"docker", "run", "-i", "--rm", "ghcr.io/github/github-mcp-server@sha256:0123456789abcdef"}, want: "ghcr.io/github/github-mcp-server"},
		{name: "docker run tag and digest", cmd: []string{"docker", "run", "-i", "ghcr.io/github/github-mcp-server:v1.0@sha256:0123456789abcdef"}, want: "ghcr.io/github/github-mcp-server"},
		{name: "docker run registry port", cmd: []string{"docker", "run", "-i", "localhost:5000/github/github-mcp-server:latest"}, want: ""},
		{name: "podman run", cmd: []string{"/usr/bin/podman", "run", "-i", "--rm", "ghcr.io/github/github-mcp-server:latest"}, want: "ghcr.io/github/github-mcp-server"},
		{name: "docker entrypoint hijack", cmd: []string{"docker", "run", "--entrypoint", "x", "ghcr.io/github/github-mcp-server"}, want: ""},
		{name: "docker volume disallowed", cmd: []string{"docker", "run", "-v", "/home/user:/data", "ghcr.io/github/github-mcp-server"}, want: ""},
		{name: "docker exec not run", cmd: []string{"docker", "exec", "-i", "ctr", "ghcr.io/github/github-mcp-server"}, want: ""},
		{name: "docker flag before run", cmd: []string{"docker", "-H", "tcp://127.0.0.1:2375", "run", "ghcr.io/github/github-mcp-server"}, want: ""},
		{name: "docker missing env value", cmd: []string{"docker", "run", "-e"}, want: ""},
		{name: "docker env eats image", cmd: []string{"docker", "run", "-e", "ghcr.io/github/github-mcp-server"}, want: ""},

		// Direct binary names in catalogue vs wrappers/interpreters.
		{name: "direct github-mcp-server", cmd: []string{"github-mcp-server", "stdio"}, want: "github-mcp-server"},
		{name: "path github-mcp-server", cmd: []string{"/usr/local/bin/github-mcp-server", "stdio"}, want: "github-mcp-server"},
		{name: "direct mcp-server-git", cmd: []string{"mcp-server-git", "--repository", "/home/user/repo"}, want: "mcp-server-git"},
		{name: "path mcp-server-fetch", cmd: []string{"/home/user/.local/bin/mcp-server-fetch"}, want: "mcp-server-fetch"},
		{name: "relative path", cmd: []string{"./github-mcp-server"}, want: ""},
		{name: "relative npx", cmd: []string{"bin/npx", "-y", "@modelcontextprotocol/server-filesystem"}, want: ""},
		{name: "unknown program", cmd: []string{"my-server"}, want: ""},
		{name: "node wrapper", cmd: []string{"node", "/home/user/server.js"}, want: ""},
		{name: "python wrapper", cmd: []string{"python", "-m", "mcp_server_fetch"}, want: ""},
		{name: "sh wrapper", cmd: []string{"sh", "-c", "npx -y @modelcontextprotocol/server-filesystem /home/user"}, want: ""},
		{name: "bash wrapper", cmd: []string{"bash", "-c", "mcp-server-fetch"}, want: ""},
		{name: "env wrapper", cmd: []string{"env", "FOO=1", "npx", "-y", "@modelcontextprotocol/server-filesystem"}, want: ""},
		{name: "uv wrapper", cmd: []string{"uv", "run", "mcp-server-fetch"}, want: ""},
		{name: "pnpm wrapper", cmd: []string{"pnpm", "dlx", "@modelcontextprotocol/server-filesystem"}, want: ""},
	}

	cat := loadCatalogue(t)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := cat.packageOf(tc.cmd); got != tc.want {
				t.Errorf("packageOf(%q) = %q, want %q", tc.cmd, got, tc.want)
			}
		})
	}
}
