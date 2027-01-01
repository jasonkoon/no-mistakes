package config

import (
	"errors"
	"fmt"
	"strings"
	"unicode"

	"github.com/kunchenguid/no-mistakes/internal/rexlauncher"
)

// RexLauncherRaw is the on-disk YAML representation of the global-only
// rex_launcher block in ~/.no-mistakes/config.yaml.
type RexLauncherRaw struct {
	Enabled        *bool  `yaml:"enabled,omitempty"`
	RexPath        string `yaml:"rex_path,omitempty"`
	Session        string `yaml:"session,omitempty"`
	SplitDirection string `yaml:"split_direction,omitempty"`
	Focus          *bool  `yaml:"focus,omitempty"`
}

// RexLauncher configures the opt-in Rex Tab 2 foreground-pane launcher for
// pipeline/review agents. Global-config-only: repository config can never
// enable, disable, or retarget the operator's multiplexer executable or
// session.
type RexLauncher struct {
	Enabled        bool
	RexPath        string
	Session        string
	SplitDirection string
	Focus          bool
}

func rexLauncherDefaults() RexLauncher {
	return RexLauncher{
		RexPath:        "rex",
		SplitDirection: rexlauncher.DefaultSplitDirection,
	}
}

func resolveRexLauncher(raw RexLauncherRaw) (RexLauncher, error) {
	cfg := rexLauncherDefaults()
	if raw.Enabled != nil {
		cfg.Enabled = *raw.Enabled
	}
	if raw.Focus != nil {
		cfg.Focus = *raw.Focus
	}
	if path := strings.TrimSpace(raw.RexPath); path != "" {
		for _, r := range path {
			if unicode.IsControl(r) {
				return RexLauncher{}, fmt.Errorf("invalid rex_launcher.rex_path: contains control character %q", r)
			}
		}
		cfg.RexPath = path
	}
	if session := strings.TrimSpace(raw.Session); session != "" {
		if err := rexlauncher.ValidateSessionTarget(session); err != nil {
			return RexLauncher{}, fmt.Errorf("invalid rex_launcher.session: %w", err)
		}
		cfg.Session = session
	}
	dir, err := rexlauncher.ValidateSplitDirection(raw.SplitDirection)
	if err != nil {
		return RexLauncher{}, err
	}
	cfg.SplitDirection = dir
	return cfg, nil
}

// EffectiveRexPath returns the configured rex executable or the default "rex".
func (r RexLauncher) EffectiveRexPath() string {
	if trimmed := strings.TrimSpace(r.RexPath); trimmed != "" {
		return trimmed
	}
	return "rex"
}

// EffectiveSplitDirection returns the configured Tab 2 split direction or
// "right".
func (r RexLauncher) EffectiveSplitDirection() string {
	if trimmed := strings.ToLower(strings.TrimSpace(r.SplitDirection)); trimmed != "" {
		return trimmed
	}
	return rexlauncher.DefaultSplitDirection
}

// ResolveSession determines whether Rex Tab 2 foreground mode is active for a
// run and which Rex session target it binds to. Explicit per-run bindings
// always activate Rex foreground mode and outrank rex_launcher.session. When
// rex_launcher.enabled is true with neither a per-run binding nor a default
// session, it fails closed instead of falling back to background execution.
func (r RexLauncher) ResolveSession(runSession string) (session string, active bool, err error) {
	if trimmed := strings.TrimSpace(runSession); trimmed != "" {
		if err := rexlauncher.ValidateSessionTarget(trimmed); err != nil {
			return "", true, err
		}
		return trimmed, true, nil
	}
	if !r.Enabled {
		return "", false, nil
	}
	if trimmed := strings.TrimSpace(r.Session); trimmed != "" {
		if err := rexlauncher.ValidateSessionTarget(trimmed); err != nil {
			return "", true, err
		}
		return trimmed, true, nil
	}
	return "", true, errors.New("rex_launcher is enabled but no Rex session is bound; pass --rex-session or set rex_launcher.session in ~/.no-mistakes/config.yaml")
}

// ApplyRexSession pins a run's immutable Rex session binding onto the merged
// runtime config so fresh launches, review roles, and crash recovery all use
// the exact bound session.
func (c *Config) ApplyRexSession(runSession *string) error {
	if c == nil || runSession == nil || strings.TrimSpace(*runSession) == "" {
		return nil
	}
	trimmed := strings.TrimSpace(*runSession)
	if err := rexlauncher.ValidateSessionTarget(trimmed); err != nil {
		return err
	}
	c.RexLauncher.Enabled = true
	c.RexLauncher.Session = trimmed
	return nil
}
