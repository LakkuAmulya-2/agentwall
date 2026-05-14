"""
AgentWall CLI — agentwall <command> [options]

Commands:
  init        Generate a starter config + policy file
  audit       Verify tamper-evidence chain of an audit log
  dashboard   Start the real-time dashboard (standalone mode)
  scan        Scan a text file or prompt for threats (offline)
  version     Print version info
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path


BANNER = r"""
  ___                     _  __        __      _ _
 / _ \  __ _  ___ _ __  | |/ /       / /  __ | | |
| |_| |/ _` |/ _ \ '_ \ | ' /       / / '_ \| | |
|  _  | (_| |  __/ | | || . \      / /| |_) | | |
|_| |_|\__, |\___|_| |_||_|\_\    /_/ | .__/|_|_|
       |___/                          |_|
"""

VERSION = "1.0.0"


def cmd_version(_args) -> None:
    print(f"AgentWall v{VERSION}")
    print("The AI Agent Security & Observability Wall")
    print("https://github.com/agentwall/agentwall")


def cmd_init(args) -> None:
    out = Path(args.output)
    out.mkdir(parents=True, exist_ok=True)

    config = {
        "security": {
            "enable_prompt_injection_detection": True,
            "prompt_injection_threshold": 0.75,
            "enable_pii_detection": True,
            "pii_redact": True,
            "enable_tool_validation": True,
            "blocked_tools": [],
            "enable_taint_tracking": True,
            "enable_mcp_guard": True,
            "enable_a2a_guard": False,
        },
        "reliability": {
            "enable_loop_detection": True,
            "max_iterations": 50,
            "enable_timeout": True,
            "step_timeout_seconds": 120,
            "total_timeout_seconds": 600,
            "enable_budget_guard": True,
            "max_tokens_per_run": 100000,
            "max_cost_usd": 5.0,
            "enable_kill_switch": True,
        },
        "observability": {
            "enable_tracing": True,
            "enable_audit_log": True,
            "enable_watermark": True,
            "audit_log_path": "./agentwall_audit.jsonl",
            "enable_metrics": True
        },
        "governance": {
            "policy_file": "./policies/default.yaml",
            "enable_rate_limiting": True,
            "rate_limit_rpm": 60,
            "enable_compliance_checks": True,
            "enable_compliance_reports": True,
            "compliance_standards": ["gdpr", "hipaa"]
        },
        "safety": {
            "enable_secret_scanner": True,
            "secret_scanner_block": True,
            "enable_content_moderation": True,
            "content_mod_block": False,
            "enable_hallucination_detection": True,
            "hallucination_warn_threshold": 0.4,
            "hallucination_block_threshold": 0.8,
            "enable_hitl": False,
            "hitl_high_risk_only": True,
            "enable_hitl_browser": True,
        },
        "dashboard": {
            "enabled": True,
            "host": "127.0.0.1",
            "port": 8765,
            "enable_policy_editor": True,
            "enable_hitl_ui": True,
            "enable_kill_switch": True,
            "enable_hub": True,
        }
    }

    import yaml
    config_path = out / "agentwall.yaml"
    config_path.write_text(yaml.dump(config, default_flow_style=False), encoding="utf-8")
    print(f"Config written → {config_path}")

    policy = """version: "1"
# AgentWall Policy File — customize to your requirements

policies:
  - name: block_shell_execution
    description: "Prevent agents from executing shell commands"
    match:
      event_type: tool.call
      tool_name: bash
    action: deny
    severity: critical

  - name: block_file_deletion
    description: "Prevent agents from deleting files"
    match:
      event_type: tool.call
      tool_name: delete_file
    action: deny
    severity: critical

  - name: warn_external_http
    description: "Warn when agents make external HTTP calls"
    match:
      event_type: tool.call
      tool_name: http_request
    action: warn
    severity: warning

  - name: limit_web_search
    description: "Rate-limit web search to 10 calls per run"
    match:
      event_type: tool.call
      tool_name: web_search
    action: count
    limit: 10
    severity: warning
"""
    policies_dir = out / "policies"
    policies_dir.mkdir(exist_ok=True)
    policy_path = policies_dir / "default.yaml"
    policy_path.write_text(policy, encoding="utf-8")
    print(f"Policy file written → {policy_path}")
    print("\nAgentWall initialized! Next steps:")
    print("  1. Review agentwall.yaml and customize settings")
    print("  2. Edit policies/default.yaml for your use case")
    print("  3. Run: agentwall dashboard  (to start the UI)")


def cmd_setup(args) -> None:
    if not args.force and Path(args.output).exists() and (Path(args.output) / 'agentwall.yaml').exists():
        print(f"Setup already appears to exist in {args.output}. Use --force to overwrite.")
        return

    cmd_init(argparse.Namespace(output=args.output))
    if args.dashboard:
        config_path = Path(args.output) / "agentwall.yaml"
        import yaml
        config = yaml.safe_load(config_path.read_text(encoding='utf-8'))
        config.setdefault('dashboard', {})
        config['dashboard'].update({'enabled': True, 'host': '127.0.0.1', 'port': 8765})
        config_path.write_text(yaml.dump(config, default_flow_style=False), encoding='utf-8')
        print(f"Dashboard support enabled in {config_path}")

    print("\nOne-command setup complete. Next steps:")
    print(f"  1. cd {args.output}")
    print("  2. pip install -e .")
    print("  3. agentwall dashboard")


def cmd_audit(args) -> None:
    from agentwall.observability.audit_log import verify_audit_log
    path = args.file
    if not Path(path).exists():
        print(f"Error: file not found: {path}", file=sys.stderr)
        sys.exit(1)

    print(f"Verifying audit log: {path}")
    valid, errors = verify_audit_log(path)
    if valid:
        print("✓ Audit log integrity verified — chain is intact")
    else:
        print(f"✗ Audit log verification FAILED ({len(errors)} errors):")
        for e in errors:
            print(f"  • {e}")
        sys.exit(1)


def cmd_scan(args) -> None:
    text = Path(args.file).read_text(encoding="utf-8") if args.file else sys.stdin.read()

    from agentwall.security.prompt_injection import scan_text
    from agentwall.security.pii_detector import detect_and_redact

    print("=== Prompt Injection Scan ===")
    score, label, snippet = scan_text(text)
    if score > 0:
        print(f"  Score: {score:.2f} | Label: {label}")
        print(f"  Snippet: {snippet}")
        status = "CRITICAL" if score >= 0.75 else "WARNING"
        print(f"  Status: {status}")
    else:
        print("  Clean — no injection patterns detected")

    print("\n=== PII Scan ===")
    redacted, matches = detect_and_redact(text)
    if matches:
        types = list({m.pii_type for m in matches})
        print(f"  Found {len(matches)} PII instances: {', '.join(types)}")
    else:
        print("  Clean — no PII detected")

    if args.redact and matches:
        print("\n=== Redacted Output ===")
        print(redacted)


def cmd_dashboard(args) -> None:
    async def run():
        from agentwall.core.wall import AgentWall
        from agentwall.core.config import AgentWallConfig

        if args.config:
            try:
                cfg = AgentWallConfig.from_file(args.config)
            except Exception as exc:
                print(f"Failed to load config {args.config}: {exc}", file=sys.stderr)
                sys.exit(1)
        else:
            cfg = AgentWallConfig()

        cfg.dashboard.host = args.host
        cfg.dashboard.port = args.port
        cfg.dashboard.enabled = True

        wall = AgentWall(cfg)
        await wall.start()
        print(BANNER)
        print(f"AgentWall Dashboard → http://{args.host}:{args.port}")
        print("Press Ctrl+C to stop\n")
        try:
            while True:
                await asyncio.sleep(1)
        except (KeyboardInterrupt, asyncio.CancelledError):
            await wall.stop()
            print("\nDashboard stopped.")

    asyncio.run(run())


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="agentwall",
        description="AgentWall — AI Agent Security, Observability & Governance",
    )
    sub = parser.add_subparsers(dest="command")

    # version
    sub.add_parser("version", help="Print version")

    # init
    p_init = sub.add_parser("init", help="Initialize config and policy files")
    p_init.add_argument("--output", "-o", default=".", help="Output directory (default: .)")

    # audit
    p_audit = sub.add_parser("audit", help="Verify audit log integrity")
    p_audit.add_argument("file", help="Path to agentwall_audit.jsonl")

    # scan
    p_scan = sub.add_parser("scan", help="Scan text for threats offline")
    p_scan.add_argument("--file", "-f", help="File to scan (default: stdin)")
    p_scan.add_argument("--redact", action="store_true", help="Print redacted output")

    # dashboard
    p_dash = sub.add_parser("dashboard", help="Start dashboard in standalone mode")
    p_dash.add_argument("--host", default="127.0.0.1")
    p_dash.add_argument("--port", type=int, default=8765)
    p_dash.add_argument("--config", "-c", help="Optional config file to load")

    p_setup = sub.add_parser("setup", help="Run one-command AgentWall setup")
    p_setup.add_argument("--output", "-o", default=".", help="Output directory for config and policies")
    p_setup.add_argument("--dashboard", action="store_true", help="Enable dashboard settings in generated config")
    p_setup.add_argument("--force", action="store_true", help="Overwrite existing files if present")

    args = parser.parse_args()

    dispatch = {
        "version": cmd_version,
        "init": cmd_init,
        "audit": cmd_audit,
        "scan": cmd_scan,
        "dashboard": cmd_dashboard,
        "setup": cmd_setup,
    }

    if args.command not in dispatch:
        print(BANNER)
        parser.print_help()
        return

    dispatch[args.command](args)


if __name__ == "__main__":
    main()
