// Command fakerex is a lightweight non-race test helper binary used by
// rexlauncher, agent, and daemon integration tests. It serves two roles:
//  1. Real `--internal-rex-exec <sock>` helper via rexlauncher.RunHelper.
//  2. Thin fake `rex` CLI client forwarding argv to an in-process fake Rex
//     HTTP controller started by rextest.NewServer.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"

	"github.com/kunchenguid/no-mistakes/internal/rexlauncher"
)

type rpcRequest struct {
	Args []string `json:"args"`
}

type rpcResponse struct {
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
	ExitCode int    `json:"exit_code"`
}

func main() {
	if handled, code, err := rexlauncher.RunHelper(os.Args[1:]); handled {
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
		}
		os.Exit(code)
	}
	if len(os.Args) >= 3 && os.Args[1] == "--fake-rex-addr" {
		os.Exit(runFakeRexClient(os.Args[2], os.Args[3:]))
	}
	fmt.Fprintln(os.Stderr, "fakerex: unexpected invocation")
	os.Exit(2)
}

func runFakeRexClient(addr string, args []string) int {
	body, err := json.Marshal(rpcRequest{Args: args})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	resp, err := http.Post(addr+"/rex", "application/json", bytes.NewReader(body))
	if err != nil {
		fmt.Fprintf(os.Stderr, "connect to fake rex server: %v\n", err)
		return 1
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read fake rex response: %v\n", err)
		return 1
	}
	var res rpcResponse
	if err := json.Unmarshal(raw, &res); err != nil {
		fmt.Fprintf(os.Stderr, "decode fake rex response: %v\n", err)
		return 1
	}
	if res.Stdout != "" {
		_, _ = io.WriteString(os.Stdout, res.Stdout)
	}
	if res.Stderr != "" {
		_, _ = io.WriteString(os.Stderr, res.Stderr)
	}
	return res.ExitCode
}
