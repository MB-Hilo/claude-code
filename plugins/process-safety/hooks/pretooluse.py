#!/usr/bin/env python3
"""
Claude Code Hook: Process Safety Guard
=======================================
This PreToolUse hook prevents Claude Code from accidentally terminating itself
or the development environment by blocking dangerous process kill commands.

PROBLEM:
--------
Claude Code runs on Node.js. When asked to kill Node.js processes (like dev servers),
Claude may use broad commands like:
  - `pkill node` / `pkill -f node` / `killall node` (Unix)
  - `taskkill /F /IM node.exe` (Windows)

These commands kill ALL Node.js processes, including:
  - Claude Code itself (Node.js-based)
  - VS Code (Electron/Node.js-based)
  - Any other Node.js development tools

This results in:
  - Claude Code crashing mid-conversation
  - Loss of conversation context
  - VS Code and other tools terminating unexpectedly

SOLUTION:
---------
This hook intercepts Bash commands and blocks dangerous patterns,
suggesting safe alternatives instead.

SAFE ALTERNATIVES:
------------------
Unix/macOS:
  lsof -ti :PORT | xargs kill -9          # Kill by port
  kill -9 <PID>                            # Kill by specific PID
  pkill -f "node server.js"                # Kill specific script only

Windows:
  netstat -ano | findstr :PORT             # Find PID by port, then:
  taskkill /PID <PID> /F                   # Kill specific PID
  powershell -c "Get-NetTCPConnection -LocalPort PORT | Stop-Process -Force"

Package manager:
  npm stop / yarn stop                     # Graceful shutdown

Related GitHub Issues:
  - https://github.com/anthropics/claude-code/issues/3068
  - https://github.com/anthropics/claude-code/issues/9970
  - https://github.com/anthropics/claude-code/issues/10803

Installation:
-------------
Add to your project's .claude/settings.json:

{
  "plugins": ["plugins/process-safety"]
}

Or for user-wide settings in ~/.claude/settings.json.
"""

import json
import os
import re
import sys
from typing import Optional


# Patterns that kill all Node.js processes (dangerous)
DANGEROUS_PATTERNS = [
    # Unix/macOS - pkill variants
    (
        r"\bpkill\s+(-\w+\s+)*node\b",
        "pkill node",
        "Kills ALL Node.js processes including Claude Code and VS Code",
    ),
    (
        r"\bpkill\s+(-\w+\s+)*-f\s+['\"]?node['\"]?\s*$",
        "pkill -f node",
        "Kills ALL processes matching 'node' including Claude Code",
    ),
    (
        r"\bpkill\s+(-\w+\s+)*-f\s+['\"]?node\s+['\"]?\s*$",
        "pkill -f 'node '",
        "Kills ALL Node.js processes",
    ),
    # Unix/macOS - killall
    (
        r"\bkillall\s+(-\w+\s+)*node\b",
        "killall node",
        "Kills ALL Node.js processes including Claude Code and VS Code",
    ),
    # Windows - taskkill for node.exe
    (
        r"\btaskkill\s+.*(/IM|//IM)\s+node\.exe\b",
        "taskkill /IM node.exe",
        "Kills ALL Node.js processes on Windows including Claude Code",
    ),
    (
        r"\btaskkill\s+.*(/F|//F)\s+.*(/IM|//IM)\s+node\.exe\b",
        "taskkill /F /IM node.exe",
        "Force kills ALL Node.js processes on Windows",
    ),
    # Windows PowerShell variants
    (
        r"Stop-Process\s+.*-Name\s+['\"]?node['\"]?",
        "Stop-Process -Name node",
        "Kills ALL Node.js processes via PowerShell",
    ),
    (
        r"Get-Process\s+['\"]?node['\"]?\s*\|\s*Stop-Process",
        "Get-Process node | Stop-Process",
        "Kills ALL Node.js processes via PowerShell",
    ),
    # Generic kill all node patterns
    (
        r"\bkill\s+.*\$\(pgrep\s+(-\w+\s+)*node\)",
        "kill $(pgrep node)",
        "Kills ALL Node.js processes",
    ),
    (
        r"\bpgrep\s+(-\w+\s+)*node\s*\|\s*xargs\s+kill",
        "pgrep node | xargs kill",
        "Kills ALL Node.js processes",
    ),
]

# Patterns that are safe (targeting specific processes)
SAFE_PATTERNS = [
    r"lsof\s+-ti\s*:\d+",  # Port-specific kill
    r"kill\s+(-\d+\s+)?\d+",  # PID-specific kill
    r"taskkill\s+.*(/PID|//PID)\s+\d+",  # Windows PID-specific
    r"pkill\s+-f\s+['\"].*\.js['\"]",  # Specific script file
    r"pkill\s+-f\s+['\"].+\s+.+['\"]",  # Specific command with args
    r"npm\s+stop",  # Package manager
    r"yarn\s+stop",  # Package manager
    r"pnpm\s+stop",  # Package manager
]


def get_safe_alternatives() -> str:
    """Return platform-specific safe alternatives."""
    is_windows = os.name == "nt" or sys.platform == "win32"

    if is_windows:
        return """
SAFE ALTERNATIVES (Windows):
  1. Kill by port:
     netstat -ano | findstr :PORT
     taskkill /PID <PID> /F

  2. PowerShell by port:
     powershell -c "Get-NetTCPConnection -LocalPort PORT | ForEach-Object { Stop-Process -Id $_.OwningProcess -Force }"

  3. Kill specific process by PID:
     taskkill /PID <PID> /F

  4. Use npm/yarn stop:
     npm stop
"""
    else:
        return """
SAFE ALTERNATIVES (Unix/macOS):
  1. Kill by port:
     lsof -ti :PORT | xargs kill -9

  2. Kill specific script only:
     pkill -f "node server.js"
     pkill -f "npm run dev"

  3. Kill by specific PID:
     kill -9 <PID>

  4. Use npm/yarn stop:
     npm stop
"""


def is_safe_command(command: str) -> bool:
    """Check if the command uses safe patterns."""
    for pattern in SAFE_PATTERNS:
        if re.search(pattern, command, re.IGNORECASE):
            return True
    return False


def check_dangerous_command(command: str) -> Optional[tuple[str, str]]:
    """
    Check if command contains dangerous patterns.
    Returns (pattern_name, reason) if dangerous, None if safe.
    """
    # First check if it's a safe pattern (more specific targeting)
    if is_safe_command(command):
        return None

    # Check for dangerous patterns
    for pattern, name, reason in DANGEROUS_PATTERNS:
        if re.search(pattern, command, re.IGNORECASE):
            return (name, reason)

    return None


def main():
    try:
        input_data = json.load(sys.stdin)
    except json.JSONDecodeError as e:
        print(f"Error: Invalid JSON input: {e}", file=sys.stderr)
        sys.exit(1)

    tool_name = input_data.get("tool_name", "")
    if tool_name != "Bash":
        # Not a Bash command, allow it
        sys.exit(0)

    tool_input = input_data.get("tool_input", {})
    command = tool_input.get("command", "")

    if not command:
        sys.exit(0)

    # Check for dangerous patterns
    result = check_dangerous_command(command)

    if result:
        pattern_name, reason = result
        alternatives = get_safe_alternatives()

        error_message = f"""
BLOCKED: Dangerous process termination command detected!

Command: {pattern_name}
Reason: {reason}

CRITICAL: Claude Code and VS Code both run on Node.js.
Killing all Node processes will terminate Claude Code itself,
causing loss of conversation context and crashing the session.

{alternatives}

Please use a targeted command that only kills the specific process you want to stop.
Ask the user for the port number or use 'lsof -i -P' / 'netstat -ano' to find the specific process.
"""
        print(error_message.strip(), file=sys.stderr)
        # Exit code 2 blocks the tool call and shows stderr to Claude
        sys.exit(2)

    # Command is safe, allow it
    sys.exit(0)


if __name__ == "__main__":
    main()
