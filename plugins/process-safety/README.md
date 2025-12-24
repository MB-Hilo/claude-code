# Process Safety Plugin

A critical safety plugin that prevents Claude Code from accidentally terminating itself or the development environment when killing Node.js processes.

## Problem

Claude Code runs on Node.js. When asked to kill Node.js processes (like development servers), Claude may use broad commands such as:

- `pkill node` / `pkill -f node` / `killall node` (Unix/macOS)
- `taskkill /F /IM node.exe` (Windows)
- `Get-Process node | Stop-Process` (PowerShell)

These commands kill **ALL** Node.js processes, including:

- **Claude Code itself** (Node.js-based)
- **VS Code** (Electron/Node.js-based)
- Other Node.js development tools

This results in:
- Claude Code crashing mid-conversation
- Loss of conversation context
- VS Code and other tools terminating unexpectedly
- Broken development workflow

## Solution

This plugin provides a PreToolUse hook that:

1. Intercepts Bash commands before execution
2. Detects dangerous process-kill patterns
3. Blocks dangerous commands
4. Suggests safe alternatives to Claude

## Safe Alternatives

### Unix/macOS

```bash
# Kill by port (SAFE)
lsof -ti :3000 | xargs kill -9

# Kill specific script only (SAFE)
pkill -f "node server.js"
pkill -f "npm run dev"

# Kill by specific PID (SAFE)
kill -9 12345

# Use package manager (SAFE)
npm stop
yarn stop
```

### Windows

```powershell
# Find process by port, then kill by PID (SAFE)
netstat -ano | findstr :3000
taskkill /PID 12345 /F

# PowerShell by port (SAFE)
powershell -c "Get-NetTCPConnection -LocalPort 3000 | ForEach-Object { Stop-Process -Id $_.OwningProcess -Force }"

# Use package manager (SAFE)
npm stop
```

## Installation

### Project-level

Add to your project's `.claude/settings.json`:

```json
{
  "plugins": ["plugins/process-safety"]
}
```

### User-level

Add to `~/.claude/settings.json`:

```json
{
  "plugins": ["path/to/plugins/process-safety"]
}
```

## Detected Patterns

The hook blocks these dangerous patterns:

| Pattern | Platform | Risk |
|---------|----------|------|
| `pkill node` | Unix/macOS | Kills all Node.js processes |
| `pkill -f node` | Unix/macOS | Kills all processes matching "node" |
| `killall node` | Unix/macOS | Kills all Node.js processes |
| `taskkill /IM node.exe` | Windows | Kills all Node.js processes |
| `taskkill /F /IM node.exe` | Windows | Force kills all Node.js processes |
| `Stop-Process -Name node` | PowerShell | Kills all Node.js processes |
| `pgrep node \| xargs kill` | Unix/macOS | Kills all Node.js processes |

## Allowed Patterns

The hook allows these safe patterns:

- Port-specific: `lsof -ti :PORT | xargs kill`
- PID-specific: `kill -9 <PID>`, `taskkill /PID <PID>`
- Script-specific: `pkill -f "node server.js"`
- Package manager: `npm stop`, `yarn stop`, `pnpm stop`

## Related Issues

This plugin addresses the following GitHub issues:

- [#3068](https://github.com/anthropics/claude-code/issues/3068) - Claude Code kills itself AND VS Code when using 'pkill node'
- [#9970](https://github.com/anthropics/claude-code/issues/9970) - Claude Code terminates itself when asked to kill Node.js processes
- [#10803](https://github.com/anthropics/claude-code/issues/10803) - KillShell and Bash Commands Cause Claude Code to Crash/Terminate

## How It Works

1. The hook runs before every Bash tool execution
2. It parses the command for dangerous patterns
3. If a dangerous pattern is found:
   - The command is blocked (exit code 2)
   - An error message with safe alternatives is shown to Claude
4. Claude receives the feedback and uses a safer command

## Testing

To test the hook manually:

```bash
echo '{"tool_name": "Bash", "tool_input": {"command": "pkill node"}}' | python3 hooks/pretooluse.py
# Should exit with code 2 and print error

echo '{"tool_name": "Bash", "tool_input": {"command": "lsof -ti :3000 | xargs kill -9"}}' | python3 hooks/pretooluse.py
# Should exit with code 0 (allowed)
```

## Requirements

- Python 3.6+
- No external dependencies

## License

MIT License - See repository LICENSE file
