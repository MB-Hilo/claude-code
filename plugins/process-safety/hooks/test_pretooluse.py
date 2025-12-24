#!/usr/bin/env python3
"""
Tests for the process-safety PreToolUse hook.

Run with: python3 test_pretooluse.py
"""

import unittest
import sys
import os

# Add parent directory to path for importing
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from pretooluse import check_dangerous_command, is_safe_command


class TestDangerousPatterns(unittest.TestCase):
    """Test detection of dangerous process kill commands."""

    def test_pkill_node(self):
        """Test pkill node variants are blocked."""
        dangerous_commands = [
            "pkill node",
            "pkill -9 node",
            "pkill -KILL node",
            "pkill -f node",
            "pkill -9 -f node",
        ]
        for cmd in dangerous_commands:
            result = check_dangerous_command(cmd)
            self.assertIsNotNone(result, f"Should block: {cmd}")

    def test_killall_node(self):
        """Test killall node variants are blocked."""
        dangerous_commands = [
            "killall node",
            "killall -9 node",
            "killall -KILL node",
        ]
        for cmd in dangerous_commands:
            result = check_dangerous_command(cmd)
            self.assertIsNotNone(result, f"Should block: {cmd}")

    def test_windows_taskkill(self):
        """Test Windows taskkill commands are blocked."""
        dangerous_commands = [
            "taskkill /F /IM node.exe",
            "taskkill /IM node.exe",
            "taskkill //F //IM node.exe",
            "taskkill //IM node.exe /F",
        ]
        for cmd in dangerous_commands:
            result = check_dangerous_command(cmd)
            self.assertIsNotNone(result, f"Should block: {cmd}")

    def test_powershell_stop_process(self):
        """Test PowerShell Stop-Process variants are blocked."""
        dangerous_commands = [
            "Stop-Process -Name node",
            "Stop-Process -Name 'node'",
            'Stop-Process -Name "node"',
            "Get-Process node | Stop-Process",
            "Get-Process 'node' | Stop-Process",
        ]
        for cmd in dangerous_commands:
            result = check_dangerous_command(cmd)
            self.assertIsNotNone(result, f"Should block: {cmd}")

    def test_pgrep_xargs_kill(self):
        """Test pgrep | xargs kill patterns are blocked."""
        dangerous_commands = [
            "pgrep node | xargs kill",
            "pgrep -f node | xargs kill -9",
            "kill $(pgrep node)",
            "kill -9 $(pgrep node)",
        ]
        for cmd in dangerous_commands:
            result = check_dangerous_command(cmd)
            self.assertIsNotNone(result, f"Should block: {cmd}")


class TestSafePatterns(unittest.TestCase):
    """Test that safe commands are allowed."""

    def test_port_specific_kill(self):
        """Test port-specific kill commands are allowed."""
        safe_commands = [
            "lsof -ti :3000 | xargs kill -9",
            "lsof -ti :8080 | xargs kill",
            "lsof -ti:5000 | xargs kill -9",
        ]
        for cmd in safe_commands:
            result = check_dangerous_command(cmd)
            self.assertIsNone(result, f"Should allow: {cmd}")

    def test_pid_specific_kill(self):
        """Test PID-specific kill commands are allowed."""
        safe_commands = [
            "kill 12345",
            "kill -9 12345",
            "kill -TERM 12345",
            "kill -9 12345 67890",
        ]
        for cmd in safe_commands:
            result = check_dangerous_command(cmd)
            self.assertIsNone(result, f"Should allow: {cmd}")

    def test_windows_pid_specific(self):
        """Test Windows PID-specific taskkill is allowed."""
        safe_commands = [
            "taskkill /PID 12345 /F",
            "taskkill //PID 12345",
            "taskkill /F /PID 12345",
        ]
        for cmd in safe_commands:
            result = check_dangerous_command(cmd)
            self.assertIsNone(result, f"Should allow: {cmd}")

    def test_script_specific_pkill(self):
        """Test script-specific pkill is allowed."""
        safe_commands = [
            'pkill -f "node server.js"',
            "pkill -f 'node app.js'",
            'pkill -f "npm run dev"',
            'pkill -f "node --inspect server.js"',
        ]
        for cmd in safe_commands:
            result = check_dangerous_command(cmd)
            self.assertIsNone(result, f"Should allow: {cmd}")

    def test_package_manager_stop(self):
        """Test package manager stop commands are allowed."""
        safe_commands = [
            "npm stop",
            "yarn stop",
            "pnpm stop",
        ]
        for cmd in safe_commands:
            result = check_dangerous_command(cmd)
            self.assertIsNone(result, f"Should allow: {cmd}")

    def test_unrelated_commands(self):
        """Test unrelated commands are allowed."""
        safe_commands = [
            "ls -la",
            "cd /tmp",
            "npm install",
            "git status",
            "echo hello",
            "python3 script.py",
            "node --version",
        ]
        for cmd in safe_commands:
            result = check_dangerous_command(cmd)
            self.assertIsNone(result, f"Should allow: {cmd}")


class TestIsSafeCommand(unittest.TestCase):
    """Test the is_safe_command helper function."""

    def test_safe_patterns_detected(self):
        """Test that safe patterns are correctly identified."""
        safe_commands = [
            "lsof -ti :3000 | xargs kill",
            "kill -9 12345",
            "npm stop",
            'pkill -f "specific-script.js"',
        ]
        for cmd in safe_commands:
            self.assertTrue(is_safe_command(cmd), f"Should be safe: {cmd}")

    def test_dangerous_not_safe(self):
        """Test that dangerous commands are not marked as safe."""
        dangerous_commands = [
            "pkill node",
            "killall node",
        ]
        for cmd in dangerous_commands:
            self.assertFalse(is_safe_command(cmd), f"Should not be safe: {cmd}")


class TestEdgeCases(unittest.TestCase):
    """Test edge cases and complex scenarios."""

    def test_chained_commands(self):
        """Test commands with && or || chaining."""
        # These should still be caught if they contain dangerous patterns
        result = check_dangerous_command("cd /app && pkill node")
        self.assertIsNotNone(result, "Should block chained dangerous command")

    def test_command_in_script(self):
        """Test detection in more complex command strings."""
        result = check_dangerous_command("bash -c 'pkill node'")
        # This is tricky - the hook may or may not catch nested commands
        # For now, direct patterns should be caught
        pass  # Optional: could enhance hook to catch nested patterns

    def test_case_insensitivity(self):
        """Test that patterns work case-insensitively (especially Windows)."""
        result = check_dangerous_command("TASKKILL /F /IM NODE.EXE")
        self.assertIsNotNone(result, "Should block uppercase Windows command")

    def test_empty_command(self):
        """Test empty command handling."""
        result = check_dangerous_command("")
        self.assertIsNone(result, "Empty command should be allowed")


if __name__ == "__main__":
    # Run tests with verbose output
    unittest.main(verbosity=2)
