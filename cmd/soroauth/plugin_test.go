package main

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// writePlugin puts an executable named soroauth-<name> in dir and returns dir,
// for use as the only entry on PATH.
func writePlugin(t *testing.T, dir, name, script string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the plugin fixture is a shell script")
	}
	path := filepath.Join(dir, "soroauth-"+name)
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
		t.Fatalf("writing the plugin fixture: %v", err)
	}
}

// TestPluginNeverShadowsABuiltin asserts that a plugin whose name collides with
// a built-in never runs. A tool that signs transactions must not let an
// executable dropped on PATH stand in for a built-in command (#638).
func TestPluginNeverShadowsABuiltin(t *testing.T) {
	dir := t.TempDir()
	// Every one of these would be a plausible plugin file name.
	for _, name := range []string{"inspect", "sign", "payload", "verify", "help"} {
		writePlugin(t, dir, name, `echo PLUGIN_RAN; exit 0`)
	}
	t.Setenv("PATH", dir)

	for _, command := range []string{"inspect", "sign", "payload", "verify", "help"} {
		t.Run(command, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			// No flags, so a built-in fails on usage rather than succeeding.
			// What matters is only that the plugin did not run.
			_ = runWithStdin([]string{command}, &stdout, &stderr, func(string) string { return "" }, strings.NewReader(""))
			if got := stdout.String() + stderr.String(); strings.Contains(got, "PLUGIN_RAN") {
				t.Errorf("the %q plugin shadowed the built-in; output was:\n%s", command, got)
			}
		})
	}
}

// TestPluginRunsForAnUnknownCommand asserts the feature works at all: an
// unknown command is served by a matching plugin on PATH.
func TestPluginRunsForAnUnknownCommand(t *testing.T) {
	dir := t.TempDir()
	writePlugin(t, dir, "whoami", `echo PLUGIN_RAN "$@"`)
	t.Setenv("PATH", dir)

	var stdout, stderr bytes.Buffer
	err := runWithStdin([]string{"whoami", "--flag", "value"}, &stdout, &stderr, func(string) string { return "" }, strings.NewReader(""))
	if err != nil {
		t.Fatalf("running the plugin: %v (stderr=%s)", err, stderr.String())
	}
	if !strings.Contains(stdout.String(), "PLUGIN_RAN --flag value") {
		t.Errorf("plugin stdout = %q, want it to carry the forwarded arguments", stdout.String())
	}
}

// TestPluginGetsNoSecretInItsEnvironment asserts that a plugin is run with the
// sanitized environment and not this process's, so the variable --secret-env
// names never reaches an arbitrary executable found on PATH.
func TestPluginGetsNoSecretInItsEnvironment(t *testing.T) {
	const seed = "SBVVZ3VZ4ZVZ3VZ4ZVZ3VZ4ZVZ3VZ4ZVZ3VZ4ZVZ3VZ4ZVZ3VZ4ZV"

	dir := t.TempDir()
	// "set" is a shell builtin, so this works even though the sanitized PATH
	// handed to the plugin contains only what the allowlist let through.
	writePlugin(t, dir, "dumpenv", `set`)
	t.Setenv("PATH", dir+":/usr/bin:/bin")
	t.Setenv("SOROAUTH_TEST_SEED", seed)

	var stdout, stderr bytes.Buffer
	if err := runWithStdin([]string{"dumpenv"}, &stdout, &stderr, os.Getenv, strings.NewReader("")); err != nil {
		t.Fatalf("running the plugin: %v (stderr=%s)", err, stderr.String())
	}
	if strings.Contains(stdout.String(), seed) {
		t.Error("the plugin's environment carried the secret seed; it must get the sanitized environment")
	}
	if strings.Contains(stdout.String(), "SOROAUTH_TEST_SEED") {
		t.Error("the plugin's environment carried SOROAUTH_TEST_SEED; only allowlisted variables may pass")
	}
}
