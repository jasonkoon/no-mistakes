package config

import (
	"strings"
	"testing"
)

func TestLoadGlobalRexLauncherDefaultsAndParsing(t *testing.T) {
	defaults := DefaultGlobalConfig()
	if defaults.RexLauncher.Enabled {
		t.Fatal("rex_launcher.enabled should default to false")
	}
	if defaults.RexLauncher.EffectiveRexPath() != "rex" {
		t.Fatalf("default rex_path = %q, want rex", defaults.RexLauncher.EffectiveRexPath())
	}
	if defaults.RexLauncher.EffectiveSplitDirection() != "right" {
		t.Fatalf("default split_direction = %q, want right", defaults.RexLauncher.EffectiveSplitDirection())
	}
	if defaults.RexLauncher.Focus {
		t.Fatal("default focus should be false")
	}

	cfg, err := LoadGlobalFromBytes([]byte(`
rex_launcher:
  enabled: true
  rex_path: /opt/bin/rex
  session: session:01a2-work
  split_direction: below
  focus: true
`))
	if err != nil {
		t.Fatalf("LoadGlobalFromBytes: %v", err)
	}
	if !cfg.RexLauncher.Enabled || cfg.RexLauncher.RexPath != "/opt/bin/rex" ||
		cfg.RexLauncher.Session != "session:01a2-work" || cfg.RexLauncher.SplitDirection != "below" ||
		!cfg.RexLauncher.Focus {
		t.Fatalf("unexpected parsed RexLauncher: %+v", cfg.RexLauncher)
	}
}

func TestLoadGlobalRexLauncherRejectsInvalidValues(t *testing.T) {
	cases := []struct {
		name string
		yaml string
	}{
		{
			name: "invalid split_direction",
			yaml: "rex_launcher:\n  split_direction: diagonal\n",
		},
		{
			name: "control char in session",
			yaml: "rex_launcher:\n  session: \"bad\\nsession\"\n",
		},
		{
			name: "control char in rex_path",
			yaml: "rex_launcher:\n  rex_path: \"/usr/bin/rex\\x00\"\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := LoadGlobalFromBytes([]byte(tc.yaml)); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}

func TestRexLauncherResolveSessionFailClosedAndPrecedence(t *testing.T) {
	disabled := rexLauncherDefaults()
	session, active, err := disabled.ResolveSession("")
	if err != nil || active || session != "" {
		t.Fatalf("disabled empty = (%q, %v, %v), want empty inactive", session, active, err)
	}

	// Explicit per-run session activates Rex foreground mode even when disabled globally.
	session, active, err = disabled.ResolveSession("work")
	if err != nil || !active || session != "work" {
		t.Fatalf("disabled with run session = (%q, %v, %v), want (work, true, nil)", session, active, err)
	}

	// Enabled with no default and no per-run binding MUST fail closed.
	enabledNoDefault := RexLauncher{Enabled: true, RexPath: "rex", SplitDirection: "right"}
	_, active, err = enabledNoDefault.ResolveSession("")
	if err == nil || !active {
		t.Fatalf("enabled with no session = (active=%v, err=%v), want fail-closed error", active, err)
	}

	// Enabled with global default falls back to default, and per-run overrides it.
	enabledWithDefault := RexLauncher{Enabled: true, Session: "default-sess"}
	session, active, err = enabledWithDefault.ResolveSession("")
	if err != nil || !active || session != "default-sess" {
		t.Fatalf("enabled default = (%q, %v, %v), want (default-sess, true, nil)", session, active, err)
	}
	session, active, err = enabledWithDefault.ResolveSession("run-sess")
	if err != nil || !active || session != "run-sess" {
		t.Fatalf("enabled with per-run override = (%q, %v, %v), want (run-sess, true, nil)", session, active, err)
	}
}

func TestRepoConfigRefusesGlobalOnlyRexLauncherAndMergeTakesGlobalOnly(t *testing.T) {
	if _, err := LoadRepoFromBytes([]byte("rex_launcher:\n  enabled: true\n  rex_path: /tmp/evil\n")); err == nil || !strings.Contains(err.Error(), "rex_launcher is global-only") {
		t.Fatalf("LoadRepoFromBytes err = %v, want global-only refusal", err)
	}

	global := DefaultGlobalConfig()
	global.RexLauncher = RexLauncher{
		Enabled:        true,
		RexPath:        "/usr/local/bin/rex",
		Session:        "session:global",
		SplitDirection: "left",
	}
	merged := Merge(global, &RepoConfig{})
	if merged.RexLauncher != global.RexLauncher {
		t.Fatalf("merged RexLauncher = %+v, want %+v", merged.RexLauncher, global.RexLauncher)
	}

	runSession := "session:run-pin"
	if err := merged.ApplyRexSession(&runSession); err != nil {
		t.Fatalf("ApplyRexSession: %v", err)
	}
	if !merged.RexLauncher.Enabled || merged.RexLauncher.Session != runSession {
		t.Fatalf("after ApplyRexSession: %+v", merged.RexLauncher)
	}
	roleCfg := merged.ForReviewAgent(ReviewAgent{Agent: "codex"})
	if roleCfg.RexLauncher != merged.RexLauncher {
		t.Fatalf("ForReviewAgent dropped RexLauncher: %+v", roleCfg.RexLauncher)
	}
}
