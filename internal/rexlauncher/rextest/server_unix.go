//go:build unix

// Package rextest provides a stateful in-process fake Rex server and real OS
// process harness for testing Rex Tab 2 foreground-pane launches without
// touching a live desktop Rex server.
package rextest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/kunchenguid/no-mistakes/internal/rexlauncher"
)

var (
	helperOnce sync.Once
	helperBin  string
	helperErr  error
)

// HelperBinary compiles the non-race fakerex helper once per test process.
func HelperBinary(t *testing.T) string {
	t.Helper()
	helperOnce.Do(func() {
		dir, err := os.MkdirTemp("", "nm-fakerex-*")
		if err != nil {
			helperErr = err
			return
		}
		_, thisFile, _, ok := runtime.Caller(0)
		if !ok {
			helperErr = errors.New("locate rextest package directory")
			return
		}
		pkgDir := filepath.Join(filepath.Dir(thisFile), "fakerex")
		out := filepath.Join(dir, "fakerex")
		cmd := exec.Command("go", "build", "-trimpath", "-ldflags=-s -w", "-o", out, ".")
		cmd.Dir = pkgDir
		if buildOut, err := cmd.CombinedOutput(); err != nil {
			helperErr = fmt.Errorf("build fakerex: %w: %s", err, string(buildOut))
			return
		}
		helperBin = out
	})
	if helperErr != nil {
		t.Fatalf("compile fakerex helper: %v", helperErr)
	}
	return helperBin
}

// HelperCommand returns a rexlauncher.Config.HelperCommand hook pointing at
// the compiled fakerex binary's real `--internal-rex-exec` path.
func HelperCommand(t *testing.T) func(string) (string, []string, error) {
	t.Helper()
	bin := HelperBinary(t)
	return func(sockPath string) (string, []string, error) {
		return bin, []string{rexlauncher.HelperArg, sockPath}, nil
	}
}

// Server simulates a live Rex server with sessions, ordered windows (tabs),
// splits, real Setsid child processes, pane output capture, wait, and close.
type Server struct {
	t      *testing.T
	http   *httptest.Server
	rexBin string

	mu                 sync.Mutex
	nextID             int
	sessions           map[string]*Session
	blocksByID         map[string]*Block
	invocations        [][]string
	closedBlocks       []string
	serverDown         bool
	overrideProcessPID int
	disableSetsid      bool
	blockCallFail      bool
	skipHelperSetpgid  bool
	onBlockCreated     func(blockID string, cmd *exec.Cmd)
}

type Session struct {
	ID      string
	Label   string
	Windows []*Window
}

type Window struct {
	ID             string
	Label          string
	FocusedBlockID string
	Blocks         []*Block
}

type Block struct {
	ID        string
	Label     string
	WindowID  string
	Unrelated bool
	Closed    bool

	mu       sync.Mutex
	pid      int
	lastExit *exitPayload
	done     chan struct{}
	paneBuf  bytes.Buffer
	paneW    *os.File
	cmd      *exec.Cmd
}

type exitPayload struct {
	ExitCode int    `json:"exit_code"`
	Error    string `json:"error,omitempty"`
}

type rpcRequest struct {
	Args []string `json:"args"`
}

type rpcResponse struct {
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
	ExitCode int    `json:"exit_code"`
}

// NewServer starts a fresh fake Rex server and writes an isolated fake `rex`
// executable script into t.TempDir().
func NewServer(t *testing.T) *Server {
	t.Helper()
	bin := HelperBinary(t)
	s := &Server{
		t:          t,
		sessions:   make(map[string]*Session),
		blocksByID: make(map[string]*Block),
	}
	s.http = httptest.NewServer(http.HandlerFunc(s.handleHTTP))

	scriptDir := t.TempDir()
	scriptPath := filepath.Join(scriptDir, "rex")
	script := fmt.Sprintf("#!/bin/sh\nexec '%s' --fake-rex-addr '%s' \"$@\"\n", bin, s.http.URL)
	if err := os.WriteFile(scriptPath, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake rex script: %v", err)
	}
	s.rexBin = scriptPath

	t.Cleanup(func() {
		s.stopAllChildren()
		s.http.Close()
	})
	return s
}

func (s *Server) stopAllChildren() {
	s.mu.Lock()
	var blocks []*Block
	for _, sess := range s.sessions {
		for _, w := range sess.Windows {
			blocks = append(blocks, w.Blocks...)
		}
	}
	s.mu.Unlock()
	for _, b := range blocks {
		b.mu.Lock()
		pid := b.pid
		b.mu.Unlock()
		if pid > 1 {
			_ = syscall.Kill(-pid, syscall.SIGKILL)
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	}
}

// RexPath returns the executable path to configure in rex_launcher.rex_path.
func (s *Server) RexPath() string { return s.rexBin }

// AddSession creates a session with an initial Tab 1 containing one unrelated
// shell pane, optionally plus pre-existing Tab 2 panes.
func (s *Server) AddSession(id, label string, withTab2 bool) *Session {
	s.mu.Lock()
	defer s.mu.Unlock()
	tab1Block := &Block{
		ID:        s.allocID("block"),
		Label:     "tab1-shell",
		WindowID:  "",
		Unrelated: true,
		done:      make(chan struct{}),
	}
	tab1 := &Window{
		ID:             s.allocID("window"),
		Label:          "Tab1",
		FocusedBlockID: tab1Block.ID,
		Blocks:         []*Block{tab1Block},
	}
	tab1Block.WindowID = tab1.ID
	s.blocksByID[tab1Block.ID] = tab1Block

	sess := &Session{
		ID:      id,
		Label:   label,
		Windows: []*Window{tab1},
	}
	if withTab2 {
		tab2Block := &Block{
			ID:        s.allocID("block"),
			Label:     "tab2-existing",
			Unrelated: true,
			done:      make(chan struct{}),
		}
		tab2 := &Window{
			ID:             s.allocID("window"),
			Label:          "Tab2",
			FocusedBlockID: tab2Block.ID,
			Blocks:         []*Block{tab2Block},
		}
		tab2Block.WindowID = tab2.ID
		s.blocksByID[tab2Block.ID] = tab2Block
		sess.Windows = append(sess.Windows, tab2)
	}
	s.sessions[id] = sess
	return sess
}

func (s *Server) SetServerDown(down bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.serverDown = down
}

func (s *Server) SetOverrideProcessPID(pid int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.overrideProcessPID = pid
}

func (s *Server) SetDisableSetsid(disable bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.disableSetsid = disable
}

func (s *Server) SetBlockCallFail(fail bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.blockCallFail = fail
}

func (s *Server) Invocations() [][]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([][]string, len(s.invocations))
	for i, inv := range s.invocations {
		out[i] = slices.Clone(inv)
	}
	return out
}

func (s *Server) ClosedBlocks() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.closedBlocks)
}

func (s *Server) WindowCount(sessionID string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess := s.sessions[sessionID]
	if sess == nil {
		return 0
	}
	return len(sess.Windows)
}

func (s *Server) Tab2Blocks(sessionID string) []*Block {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess := s.sessions[sessionID]
	if sess == nil || len(sess.Windows) < 2 {
		return nil
	}
	return slices.Clone(sess.Windows[1].Blocks)
}

func (s *Server) PaneOutput(blockID string) string {
	b := s.findBlockByID(blockID)
	if b == nil {
		return ""
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.paneBuf.String()
}

func (s *Server) allocID(prefix string) string {
	s.nextID++
	return fmt.Sprintf("%s:%08x", prefix, s.nextID)
}

func (s *Server) findSessionLocked(target string) *Session {
	if sess, ok := s.sessions[target]; ok {
		return sess
	}
	for _, sess := range s.sessions {
		if strings.EqualFold(sess.Label, target) {
			return sess
		}
		for _, w := range sess.Windows {
			for _, b := range w.Blocks {
				if b.ID == target && !b.Closed {
					return sess
				}
			}
		}
	}
	return nil
}

func (s *Server) findBlockByID(blockID string) *Block {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.blocksByID[blockID]
}

func (s *Server) handleHTTP(w http.ResponseWriter, r *http.Request) {
	var req rpcRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	res := s.dispatch(req.Args)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(res)
}

func (s *Server) dispatch(rawArgs []string) rpcResponse {
	s.mu.Lock()
	s.invocations = append(s.invocations, slices.Clone(rawArgs))
	down := s.serverDown
	s.mu.Unlock()

	if down {
		return rpcResponse{Stderr: "dial unix /run/user/1000/rex/server.sock: connection refused\n", ExitCode: 1}
	}

	// Strip leading global flags like --autostart=false.
	args := rawArgs
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		args = args[1:]
	}
	if len(args) == 0 {
		return rpcResponse{Stderr: "missing subcommand\n", ExitCode: 2}
	}
	switch args[0] {
	case "session":
		if len(args) >= 2 && args[1] == "inspect" {
			return s.handleSessionInspect(args[2:])
		}
	case "run":
		return s.handleRun(args[1:])
	case "block":
		if len(args) >= 2 {
			switch args[1] {
			case "call":
				return s.handleBlockCall(args[2:])
			case "close":
				return s.handleBlockClose(args[2:])
			}
		}
	case "wait":
		return s.handleWait(args[1:])
	}
	return rpcResponse{Stderr: fmt.Sprintf("unsupported fake rex command: %v\n", args), ExitCode: 2}
}

func (s *Server) handleSessionInspect(args []string) rpcResponse {
	target := ""
	for _, a := range args {
		if !strings.HasPrefix(a, "-") && target == "" {
			target = a
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sess := s.findSessionLocked(target)
	if sess == nil {
		return rpcResponse{Stderr: fmt.Sprintf("session %q not found\n", target), ExitCode: 3}
	}
	type blockJSON struct {
		BlockID string `json:"block_id"`
		Label   string `json:"label"`
	}
	type layerJSON struct {
		LayerID string      `json:"layer_id"`
		Kind    string      `json:"kind"`
		Blocks  []blockJSON `json:"blocks"`
	}
	type winJSON struct {
		WindowID       string      `json:"window_id"`
		Label          string      `json:"label"`
		FocusedBlockID string      `json:"focused_block_id"`
		Layers         []layerJSON `json:"layers"`
	}
	type viewJSON struct {
		SessionID      string    `json:"session_id"`
		Label          string    `json:"label"`
		ActiveWindowID string    `json:"active_window_id"`
		Windows        []winJSON `json:"windows"`
	}
	v := viewJSON{SessionID: sess.ID, Label: sess.Label}
	if len(sess.Windows) > 0 {
		v.ActiveWindowID = sess.Windows[0].ID
	}
	for _, w := range sess.Windows {
		wj := winJSON{WindowID: w.ID, Label: w.Label, FocusedBlockID: w.FocusedBlockID}
		lj := layerJSON{LayerID: "layer:" + w.ID, Kind: "tiled"}
		for _, b := range w.Blocks {
			if b.Closed {
				continue
			}
			lj.Blocks = append(lj.Blocks, blockJSON{BlockID: b.ID, Label: b.Label})
		}
		wj.Layers = []layerJSON{lj}
		v.Windows = append(v.Windows, wj)
	}
	out, _ := json.Marshal(v)
	return rpcResponse{Stdout: string(out) + "\n", ExitCode: 0}
}

func (s *Server) handleRun(args []string) rpcResponse {
	var (
		sessionTarget string
		anchorBlock   string
		windowTarget  string
		splitDir      string
		cwd           string
		label         string
		cmdArgs       []string
	)
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			cmdArgs = args[i+1:]
			break
		}
		switch {
		case a == "-s" && i+1 < len(args):
			i++
			sessionTarget = args[i]
		case a == "-b" && i+1 < len(args):
			i++
			anchorBlock = args[i]
		case a == "-w" && i+1 < len(args):
			i++
			windowTarget = args[i]
		case a == "-c" && i+1 < len(args):
			i++
			cwd = args[i]
		case a == "--label" && i+1 < len(args):
			i++
			label = args[i]
		case strings.HasPrefix(a, "--split="):
			splitDir = strings.TrimPrefix(a, "--split=")
		}
	}
	if len(cmdArgs) == 0 {
		return rpcResponse{Stderr: "missing command after --\n", ExitCode: 2}
	}

	s.mu.Lock()
	sess := s.findSessionLocked(sessionTarget)
	if sess == nil {
		s.mu.Unlock()
		return rpcResponse{Stderr: fmt.Sprintf("session %q not found\n", sessionTarget), ExitCode: 3}
	}
	blockID := s.allocID("block")
	var targetWin *Window
	createdWindow := false
	if splitDir != "" {
		for _, w := range sess.Windows {
			if windowTarget != "" && w.ID == windowTarget {
				targetWin = w
				break
			}
			for _, b := range w.Blocks {
				if anchorBlock != "" && b.ID == anchorBlock && !b.Closed {
					targetWin = w
					break
				}
			}
			if targetWin != nil {
				break
			}
		}
		if targetWin == nil {
			s.mu.Unlock()
			return rpcResponse{Stderr: "split anchor not found\n", ExitCode: 3}
		}
	} else {
		targetWin = &Window{
			ID:             s.allocID("window"),
			Label:          label,
			FocusedBlockID: blockID,
		}
		sess.Windows = append(sess.Windows, targetWin)
		createdWindow = true
	}

	block := &Block{
		ID:       blockID,
		Label:    label,
		WindowID: targetWin.ID,
		done:     make(chan struct{}),
	}
	targetWin.Blocks = append(targetWin.Blocks, block)
	s.blocksByID[block.ID] = block
	disableSetsid := s.disableSetsid
	s.mu.Unlock()

	// Create a pipe simulating the Rex terminal PTY output stream.
	paneR, paneW, err := os.Pipe()
	if err != nil {
		return rpcResponse{Stderr: err.Error() + "\n", ExitCode: 1}
	}
	block.paneW = paneW

	cmd := exec.Command(cmdArgs[0], cmdArgs[1:]...)
	if cwd != "" {
		cmd.Dir = cwd
	}
	cmd.Stdout = paneW
	cmd.Stderr = paneW
	cmd.Env = append(os.Environ(), "REX_BLOCK="+blockID, "REX_SESSION="+sess.ID, "TERM=xterm-256color")
	if !disableSetsid {
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	}
	if err := cmd.Start(); err != nil {
		_ = paneR.Close()
		_ = paneW.Close()
		return rpcResponse{Stderr: fmt.Sprintf("start block command: %v\n", err), ExitCode: 1}
	}
	_ = paneW.Close()

	block.mu.Lock()
	block.pid = cmd.Process.Pid
	block.cmd = cmd
	block.mu.Unlock()

	// Drain pane output continuously into block.paneBuf, mimicking Rex server's
	// PTY master reader.
	paneDrained := make(chan struct{})
	go func() {
		defer close(paneDrained)
		buf := make([]byte, 4096)
		for {
			n, err := paneR.Read(buf)
			if n > 0 {
				block.mu.Lock()
				_, _ = block.paneBuf.Write(buf[:n])
				block.mu.Unlock()
			}
			if err != nil {
				_ = paneR.Close()
				return
			}
		}
	}()

	// Wait for the child AND wait for pane output EOF (just like real Rex
	// delivering child_exited after the last terminal output events!).
	go func() {
		waitErr := cmd.Wait()
		<-paneDrained
		payload := exitPayload{ExitCode: 0}
		if waitErr != nil {
			var ee *exec.ExitError
			if errors.As(waitErr, &ee) && ee.ProcessState != nil {
				if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
					payload.ExitCode = -1
					payload.Error = fmt.Sprintf("signal: %s", ws.Signal())
				} else {
					payload.ExitCode = ee.ExitCode()
					payload.Error = waitErr.Error()
				}
			} else {
				payload.ExitCode = 1
				payload.Error = waitErr.Error()
			}
		}
		block.mu.Lock()
		block.lastExit = &payload
		block.mu.Unlock()
		close(block.done)
	}()

	reply := map[string]any{
		"block_ids": []string{blockID},
	}
	if createdWindow {
		reply["window_id"] = targetWin.ID
	}
	out, _ := json.Marshal(reply)
	return rpcResponse{Stdout: string(out) + "\n", ExitCode: 0}
}

func (s *Server) handleBlockCall(args []string) rpcResponse {
	var sessionTarget, blockID, method string
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "-s" && i+1 < len(args):
			i++
			sessionTarget = args[i]
		case args[i] == "-b" && i+1 < len(args):
			i++
			blockID = args[i]
		case !strings.HasPrefix(args[i], "-") && method == "":
			method = args[i]
		}
	}
	s.mu.Lock()
	fail := s.blockCallFail
	overridePID := s.overrideProcessPID
	sess := s.findSessionLocked(sessionTarget)
	var block *Block
	if sess != nil {
		for _, w := range sess.Windows {
			for _, b := range w.Blocks {
				if b.ID == blockID {
					block = b
					break
				}
			}
		}
	}
	s.mu.Unlock()
	if fail {
		return rpcResponse{Stderr: "block call failed\n", ExitCode: 1}
	}
	if block == nil {
		return rpcResponse{Stderr: fmt.Sprintf("block %q not found\n", blockID), ExitCode: 3}
	}
	if method != "process" {
		return rpcResponse{Stderr: fmt.Sprintf("unknown method %q\n", method), ExitCode: 2}
	}
	block.mu.Lock()
	pid := block.pid
	lastExit := block.lastExit
	block.mu.Unlock()

	if overridePID > 0 {
		pid = overridePID
	}
	res := map[string]any{"last_exit": lastExit}
	if lastExit == nil && pid > 0 {
		res["child"] = map[string]any{"pid": pid, "user_id": os.Getuid(), "name": "agent"}
		res["foreground"] = map[string]any{"pid": pid, "user_id": os.Getuid(), "name": "agent"}
	}
	out, _ := json.Marshal(res)
	return rpcResponse{Stdout: string(out) + "\n", ExitCode: 0}
}

func (s *Server) handleWait(args []string) rpcResponse {
	var sessionTarget, blockID string
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "-s" && i+1 < len(args):
			i++
			sessionTarget = args[i]
		case !strings.HasPrefix(args[i], "-") && blockID == "":
			blockID = args[i]
		}
	}
	s.mu.Lock()
	sess := s.findSessionLocked(sessionTarget)
	var block *Block
	if sess != nil {
		for _, w := range sess.Windows {
			for _, b := range w.Blocks {
				if b.ID == blockID {
					block = b
					break
				}
			}
		}
	}
	s.mu.Unlock()
	if block == nil {
		return rpcResponse{Stderr: fmt.Sprintf("block %q not found\n", blockID), ExitCode: 3}
	}
	<-block.done
	block.mu.Lock()
	exit := block.lastExit
	block.mu.Unlock()
	if exit == nil {
		return rpcResponse{Stderr: "block closed without exit\n", ExitCode: 1}
	}
	out, _ := json.Marshal(exit)
	code := exit.ExitCode
	if code < 0 {
		code = 1
	}
	return rpcResponse{Stdout: string(out) + "\n", ExitCode: code}
}

func (s *Server) handleBlockClose(args []string) rpcResponse {
	var sessionTarget string
	var targets []string
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "-s" && i+1 < len(args):
			i++
			sessionTarget = args[i]
		case !strings.HasPrefix(args[i], "-"):
			targets = append(targets, args[i])
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sess := s.findSessionLocked(sessionTarget)
	if sess == nil {
		return rpcResponse{Stderr: fmt.Sprintf("session %q not found\n", sessionTarget), ExitCode: 3}
	}
	for _, target := range targets {
		found := false
		for wi := 0; wi < len(sess.Windows); wi++ {
			w := sess.Windows[wi]
			for _, b := range w.Blocks {
				if b.ID == target && !b.Closed {
					b.Closed = true
					s.closedBlocks = append(s.closedBlocks, target)
					found = true
					b.mu.Lock()
					pid := b.pid
					b.mu.Unlock()
					if pid > 1 {
						_ = syscall.Kill(pid, syscall.SIGHUP)
					}
				}
			}
			// Mirror real Rex block.close: closing the last live block in a
			// window removes that window; any remaining live block keeps the
			// window open untouched.
			alive := 0
			for _, b := range w.Blocks {
				if !b.Closed {
					alive++
				}
			}
			if alive == 0 {
				sess.Windows = append(sess.Windows[:wi], sess.Windows[wi+1:]...)
				wi--
			}
		}
		if !found {
			return rpcResponse{Stderr: fmt.Sprintf("block %q not found\n", target), ExitCode: 3}
		}
	}
	return rpcResponse{Stdout: "{}\n", ExitCode: 0}
}
