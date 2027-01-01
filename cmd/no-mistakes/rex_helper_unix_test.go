//go:build unix

package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kunchenguid/no-mistakes/internal/rexlauncher"
	"github.com/kunchenguid/no-mistakes/internal/rexlauncher/rextest"
)

func TestShippedBinaryDispatchesInternalRexExecHelper(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "no-mistakes")
	build := exec.Command("go", "build", "-trimpath", "-ldflags=-s -w", "-o", bin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build no-mistakes binary: %v\n%s", err, string(out))
	}

	srv := rextest.NewServer(t)
	sess := srv.AddSession("session:01a2-shipped", "shipped", false)

	script := filepath.Join(t.TempDir(), "echo-agent.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nprintf 'shipped-ok:%s\\n' \"$(cat)\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	launcher, err := rexlauncher.New(rexlauncher.Config{
		RexPath: srv.RexPath(),
		Session: sess.ID,
		HelperCommand: func(sockPath string) (string, []string, error) {
			return bin, []string{rexlauncher.HelperArg, sockPath}, nil
		},
	})
	if err != nil {
		t.Fatalf("rexlauncher.New: %v", err)
	}

	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stderrR, stderrW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}

	proc, err := launcher.Start(context.Background(), rexlauncher.LaunchRequest{
		Path:      script,
		Args:      []string{script},
		Dir:       t.TempDir(),
		Stdin:     strings.NewReader("payload"),
		Stdout:    stdoutW,
		Stderr:    stderrW,
		AgentName: "claude",
		Purpose:   "review",
	})
	_ = stdoutW.Close()
	_ = stderrW.Close()
	if err != nil {
		_ = stdoutR.Close()
		_ = stderrR.Close()
		t.Fatalf("Start with shipped binary: %v", err)
	}

	var outBuf, errBuf bytes.Buffer
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(&outBuf, stdoutR)
		_, _ = io.Copy(&errBuf, stderrR)
		_ = stdoutR.Close()
		_ = stderrR.Close()
		proc.NotifyPipesDone()
		close(done)
	}()

	waitErr := proc.Wait()
	proc.Close()
	<-done
	if waitErr != nil {
		t.Fatalf("Wait: %v (stderr=%q)", waitErr, errBuf.String())
	}
	if outBuf.String() != "shipped-ok:payload\n" {
		t.Fatalf("stdout = %q, want %q", outBuf.String(), "shipped-ok:payload\n")
	}
	if len(srv.ClosedBlocks()) != 1 || srv.ClosedBlocks()[0] != proc.BlockID() {
		t.Fatalf("closed blocks = %v, want [%s]", srv.ClosedBlocks(), proc.BlockID())
	}
}
