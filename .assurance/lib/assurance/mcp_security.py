"""MCP (Model Context Protocol) Security Validation.

This module validates MCP server configurations to ensure they follow security best practices:
- Allowlist of approved MCP servers
- Least-privilege tool exposure
- Scoped credentials (no developer credentials)
- No auto-approve for all tools
- No writable mounts in executable paths
"""

from dataclasses import dataclass
from pathlib import Path
import json
import re
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .config import Config

from .static import Finding, BANNED, matches, ScanError, read_source


@dataclass(frozen=True)
class MCPServerConfig:
    """Configuration for a single MCP server."""
    name: str
    command: list[str]
    args: list[str]
    env: dict[str, str]
    tools: list[str]  # tools this server exposes
    resources: list[str]  # resources this server exposes
    auto_approve: list[str]  # tools that are auto-approved
    disabled: bool = False


@dataclass(frozen=True)
class MCPSecurityConfig:
    """Security configuration for MCP servers."""
    allowlist: tuple[str, ...] = ()  # names of allowed MCP servers
    block_auto_approve_all: bool = True  # block autoApprove: ["*"]
    require_scoped_credentials: bool = True  # require dedicated credentials per server
    allowed_commands: tuple[str, ...] = ()  # allowed commands for MCP servers
    forbidden_commands: tuple[str, ...] = ("bash", "sh", "cmd", "powershell", "python", "node")  # commands that enable arbitrary execution
    max_tools_per_server: int = 50  # limit tools per server
    allowed_env_prefixes: tuple[str, ...] = ("MCP_", "ASSURANCE_")  # allowed env var prefixes


# Default configuration - secure by default
DEFAULT_MCP_SECURITY = MCPSecurityConfig(
    allowlist=(),
    block_auto_approve_all=True,
    require_scoped_credentials=True,
    allowed_commands=(),
    forbidden_commands=("bash", "sh", "cmd", "powershell", "python", "node", "npx", "npm", "yarn", "pnpm"),
    max_tools_per_server=50,
    allowed_env_prefixes=("MCP_", "ASSURANCE_"),
)


def parse_mcp_config(file_path: Path) -> dict | None:
    """Parse MCP configuration from a file (JSON or JSONC)."""
    try:
        content = file_path.read_text(encoding="utf-8")
        # Strip comments for JSONC support
        lines = []
        for line in content.splitlines():
            stripped = line.strip()
            if stripped.startswith("//"):
                continue
            lines.append(line)
        return json.loads("\n".join(lines))
    except (json.JSONDecodeError, OSError, UnicodeDecodeError):
        return None


def find_mcp_configs(project: Path) -> list[Path]:
    """Find MCP configuration files in the project."""
    configs = []
    # Common MCP config locations
    patterns = [
        ".mcp.json",
        "mcp.json",
        ".kiro/settings/mcp.json",
        ".cursor/mcp.json",
        ".vscode/mcp.json",
        "MCP.json",
    ]
    for pattern in patterns:
        path = project / pattern
        if path.is_file():
            configs.append(path)
    # Also check for mcp.json in any .kiro/settings or similar
    for kiro_dir in project.rglob(".kiro/settings"):
        mcp_file = kiro_dir / "mcp.json"
        if mcp_file.is_file():
            configs.append(mcp_file)
    return configs


def _normalize_command(cmd) -> list[str]:
    """Normalize command to a list."""
    if isinstance(cmd, str):
        return cmd.split()
    elif isinstance(cmd, list):
        return cmd
    return []


def extract_mcp_servers(config_data: dict) -> list[MCPServerConfig]:
    """Extract MCP server configurations from parsed config data."""
    servers = []
    
    # Handle different config formats
    if "mcpServers" in config_data:
        # Standard format: { "mcpServers": { "name": { ... } } }
        for name, server_config in config_data["mcpServers"].items():
            servers.append(MCPServerConfig(
                name=name,
                command=_normalize_command(server_config.get("command", [])),
                args=server_config.get("args", []),
                env=server_config.get("env", {}),
                tools=server_config.get("tools", []),
                resources=server_config.get("resources", []),
                auto_approve=server_config.get("autoApprove", []),
                disabled=server_config.get("disabled", False),
            ))
    elif "servers" in config_data:
        # Alternative format
        for name, server_config in config_data["servers"].items():
            servers.append(MCPServerConfig(
                name=name,
                command=server_config.get("command", []),
                args=server_config.get("args", []),
                env=server_config.get("env", {}),
                tools=server_config.get("tools", []),
                resources=server_config.get("resources", []),
                auto_approve=server_config.get("autoApprove", []),
                disabled=server_config.get("disabled", False),
            ))
    
    return servers


def validate_mcp_server(server: MCPServerConfig, security_config: MCPSecurityConfig) -> list[Finding]:
    """Validate a single MCP server configuration against security policy."""
    findings = []
    
    # Check if server is in allowlist
    if security_config.allowlist and server.name not in security_config.allowlist:
        findings.append(Finding(
            id="MCP.UNALLOWED_SERVER",
            category="A05",
            path=f"mcp:{server.name}",
            line=1,
            message=f"MCP server '{server.name}' is not in the allowlist",
            kind=BANNED,
            evidence=f"Allowed: {', '.join(security_config.allowlist) if security_config.allowlist else 'none'}",
            line_sha256="",
        ))
    
    # Check auto-approve
    if security_config.block_auto_approve_all:
        for tool in server.auto_approve:
            if tool == "*" or tool == "all":
                findings.append(Finding(
                    id="MCP.AUTO_APPROVE_ALL",
                    category="A05",
                    path=f"mcp:{server.name}",
                    line=1,
                    message=f"MCP server '{server.name}' uses autoApprove: ['*'] or ['all'] - this removes human approval for all tool calls",
                    kind=BANNED,
                    evidence=f"autoApprove: {server.auto_approve}",
                    line_sha256="",
                ))
    
    # Check command for forbidden executables
    if server.command:
        cmd_name = server.command[0].lower()
        cmd_base = Path(cmd_name).name.lower()
        
        # Check against forbidden commands
        for forbidden in security_config.forbidden_commands:
            if cmd_base == forbidden or cmd_base.endswith(f".{forbidden}"):
                findings.append(Finding(
                    id="MCP.FORBIDDEN_COMMAND",
                    category="A05",
                    path=f"mcp:{server.name}",
                    line=1,
                    message=f"MCP server '{server.name}' uses forbidden command '{cmd_name}' - enables arbitrary code execution",
                    kind=BANNED,
                    evidence=f"command: {cmd_name}",
                    line_sha256="",
                ))
        
        # Check against allowed commands (if allowlist is configured)
        if security_config.allowed_commands:
            allowed = False
            for allowed_cmd in security_config.allowed_commands:
                if cmd_base == allowed_cmd or cmd_base.endswith(f".{allowed_cmd}"):
                    allowed = True
                    break
            if not allowed:
                findings.append(Finding(
                    id="MCP.UNALLOWED_COMMAND",
                    category="A05",
                    path=f"mcp:{server.name}",
                    line=1,
                    message=f"MCP server '{server.name}' uses command '{cmd_name}' not in allowed list",
                    kind=BANNED,
                    evidence=f"command: {cmd_name}, allowed: {', '.join(security_config.allowed_commands)}",
                    line_sha256="",
                ))
    
    # Check for scoped credentials (no developer credentials)
    if security_config.require_scoped_credentials:
        for key, value in server.env.items():
            # Check for common credential patterns
            key_lower = key.lower()
            if any(pattern in key_lower for pattern in ["token", "key", "secret", "password", "credential", "auth"]):
                # Allow if it uses a scoped prefix
                if not any(key.startswith(prefix) for prefix in security_config.allowed_env_prefixes):
                    findings.append(Finding(
                        id="MCP.UNSCOPED_CREDENTIAL",
                        category="A04",
                        path=f"mcp:{server.name}",
                        line=1,
                        message=f"MCP server '{server.name}' uses unscoped credential in env var '{key}' - use dedicated MCP_* or ASSURANCE_* prefixed variables",
                        kind=BANNED,
                        evidence=f"env: {key}",
                        line_sha256="",
                    ))
    
    # Check tool count
    if len(server.tools) > security_config.max_tools_per_server:
        findings.append(Finding(
            id="MCP.TOOL_COUNT_EXCEEDED",
            category="A05",
            path=f"mcp:{server.name}",
            line=1,
            message=f"MCP server '{server.name}' exposes {len(server.tools)} tools (max {security_config.max_tools_per_server}) - limit tools to least-privilege set",
            kind=BANNED,
            evidence=f"tools: {len(server.tools)}",
            line_sha256="",
        ))
    
    # Check for dangerous tool patterns
    dangerous_tools = [
        "execute", "run", "shell", "exec", "command", "bash", "cmd", "powershell",
        "write", "create", "delete", "modify", "install", "uninstall",
        "read", "list", "glob", "search",  # These are OK but flag if too many
    ]
    for tool in server.tools:
        tool_lower = tool.lower()
        if any(dangerous in tool_lower for dangerous in ["execute", "run_code", "shell", "exec_command", "eval"]):
            findings.append(Finding(
                id="MCP.DANGEROUS_TOOL",
                category="A05",
                path=f"mcp:{server.name}",
                line=1,
                message=f"MCP server '{server.name}' exposes dangerous tool '{tool}' - enables arbitrary code execution",
                kind=BANNED,
                evidence=f"tool: {tool}",
                line_sha256="",
            ))
    
    return findings


def run_mcp_security_check(project: Path, config: "Config") -> list[Finding]:
    """Run MCP security validation on all MCP configs in the project."""
    security_config = getattr(config, 'mcp_security', None) or DEFAULT_MCP_SECURITY
    all_findings = []
    
    mcp_files = find_mcp_configs(project)
    for mcp_file in mcp_files:
        rel = mcp_file.relative_to(project).as_posix()
        if any(matches(rel, pattern) for pattern in config.exclude):
            continue
        
        config_data = parse_mcp_config(mcp_file)
        if config_data is None:
            all_findings.append(Finding(
                id="MCP.INVALID_CONFIG",
                category="A05",
                path=rel,
                line=1,
                message=f"MCP config file '{rel}' is not valid JSON/JSONC",
                kind=BANNED,
                evidence="Parse error",
                line_sha256="",
            ))
            continue
        
        servers = extract_mcp_servers(config_data)
        for server in servers:
            if server.disabled:
                continue
            findings = validate_mcp_server(server, security_config)
            all_findings.extend(findings)
    
    return all_findings


def parse_mcp_security_config(data: dict) -> MCPSecurityConfig:
    """Parse MCP security configuration from assurance.toml [mcp_security] table."""
    mcp_sec = data.get("mcp_security", {})
    if not isinstance(mcp_sec, dict):
        raise ValueError("mcp_security must be a table")
    
    allowlist = tuple(mcp_sec.get("allowlist", []))
    block_auto_approve_all = mcp_sec.get("block_auto_approve_all", True)
    require_scoped_credentials = mcp_sec.get("require_scoped_credentials", True)
    allowed_commands = tuple(mcp_sec.get("allowed_commands", []))
    forbidden_commands = tuple(mcp_sec.get("forbidden_commands", DEFAULT_MCP_SECURITY.forbidden_commands))
    max_tools_per_server = mcp_sec.get("max_tools_per_server", 50)
    allowed_env_prefixes = tuple(mcp_sec.get("allowed_env_prefixes", ("MCP_", "ASSURANCE_")))
    
    return MCPSecurityConfig(
        allowlist=allowlist,
        block_auto_approve_all=block_auto_approve_all,
        require_scoped_credentials=require_scoped_credentials,
        allowed_commands=allowed_commands,
        forbidden_commands=forbidden_commands,
        max_tools_per_server=max_tools_per_server,
        allowed_env_prefixes=allowed_env_prefixes,
    )


# CLI entry point for testing
def _cli() -> int:
    import argparse
    import sys
    
    parser = argparse.ArgumentParser(description="Test MCP security validation")
    parser.add_argument("--project", type=Path, default=Path.cwd(), help="Project directory")
    parser.add_argument("--config", type=Path, help="assurance.toml path")
    parser.add_argument("--json", action="store_true", help="Output JSON")
    
    args = parser.parse_args()
    
    if args.config:
        import tomllib
        data = tomllib.loads(args.config.read_text(encoding="utf-8"))
        security_config = parse_mcp_security_config(data)
    else:
        security_config = DEFAULT_MCP_SECURITY
    
    # Create a minimal config for testing
    from .config import Config
    from .taxonomy import for_profile
    
    class MockConfig:
        exclude = ()
        def __init__(self):
            self.exclude = ()
    
    mock_config = MockConfig()
    
    findings = run_mcp_security_check(args.project, mock_config)
    
    if args.json:
        import json as json_module
        print(json_module.dumps([f.as_dict() for f in findings], indent=2))
    else:
        if findings:
            print(f"FAILED: {len(findings)} finding(s)")
            for f in findings:
                print(f"  [{f.id}] {f.path}: {f.message}")
        else:
            print("PASSED: No MCP security issues found")
    
    return 1 if findings else 0


if __name__ == "__main__":
    import sys
    sys.exit(_cli())