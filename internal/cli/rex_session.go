package cli

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"github.com/kunchenguid/no-mistakes/internal/config"
	"github.com/kunchenguid/no-mistakes/internal/ipc"
	"github.com/kunchenguid/no-mistakes/internal/rexlauncher"
	"github.com/spf13/cobra"
)

func bindRexSessionFlag(cmd *cobra.Command) {
	cmd.Flags().String("rex-session", "", "run pipeline/review agents as foreground jobs on Tab 2 of this Rex session (ID, label, or $REX_BLOCK)")
}

func rexSessionFromFlags(cmd *cobra.Command, globalCfg *config.GlobalConfig) (session string, explicit bool, err error) {
	if cmd != nil && cmd.Flags().Lookup("rex-session") != nil && cmd.Flags().Changed("rex-session") {
		value, _ := cmd.Flags().GetString("rex-session")
		if err := rexlauncher.ValidateSessionTarget(value); err != nil {
			return "", true, fmt.Errorf("--rex-session: %w", err)
		}
		return strings.TrimSpace(value), true, nil
	}
	if globalCfg != nil && globalCfg.RexLauncher.Enabled && strings.TrimSpace(globalCfg.RexLauncher.Session) == "" {
		if ambient := rexlauncher.CaptureEnvSession(); ambient != "" {
			if err := rexlauncher.ValidateSessionTarget(ambient); err != nil {
				return "", false, fmt.Errorf("ambient Rex session: %w", err)
			}
			return ambient, false, nil
		}
	}
	return "", false, nil
}

func resolveAndRequireDaemonRexSession(client interface{ Call(string, any, any) error }, target string) (string, error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return "", nil
	}
	if err := rexlauncher.ValidateSessionTarget(target); err != nil {
		return "", err
	}
	var result ipc.ProbeRexSessionResult
	if err := client.Call(ipc.MethodProbeRexSession, &ipc.ProbeRexSessionParams{Session: target}, &result); err != nil {
		var rpcErr *ipc.RPCError
		if errors.As(err, &rpcErr) && rpcErr.Code == ipc.ErrMethodNotFound {
			return "", fmt.Errorf("daemon does not support --rex-session; update and restart the daemon before starting a run")
		}
		return "", err
	}
	if !result.OK || strings.TrimSpace(result.SessionID) == "" {
		return "", fmt.Errorf("daemon declined Rex session binding %q; refusing to fall back to background execution", target)
	}
	return strings.TrimSpace(result.SessionID), nil
}

func formatRexSessionPushOption(session string) string {
	session = strings.TrimSpace(session)
	if session == "" {
		return ""
	}
	return rexlauncher.PushOptionPrefix + base64.RawURLEncoding.EncodeToString([]byte(session))
}

func parseRexSessionPushOptions(options []string) (string, error) {
	value := ""
	for _, option := range options {
		encoded, ok := strings.CutPrefix(option, rexlauncher.PushOptionPrefix)
		if !ok {
			continue
		}
		decoded, err := base64.RawURLEncoding.DecodeString(encoded)
		if err != nil {
			return "", fmt.Errorf("decode rex session push option: %w", err)
		}
		parsed := strings.TrimSpace(string(decoded))
		if err := rexlauncher.ValidateSessionTarget(parsed); err != nil {
			return "", fmt.Errorf("invalid rex session push option: %w", err)
		}
		if value != "" && value != parsed {
			return "", fmt.Errorf("conflicting rex session push options")
		}
		value = parsed
	}
	return value, nil
}
