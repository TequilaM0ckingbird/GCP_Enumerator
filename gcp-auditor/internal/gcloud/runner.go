package gcloud

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

func looksLikeJSONOutput(args []string) bool {
	for _, a := range args {
		aa := a
		// common patterns: --format=json or --format="json"
		if aa == "--format=json" {
			return true
		}
		if len(aa) >= 9 && aa[:9] == "--format=" {
			// accept json, json(...)
			v := aa[9:]
			if len(v) >= 4 && v[:4] == "json" {
				return true
			}
		}
	}
	return false
}

type Runner struct {
	Binary  string
	Timeout time.Duration
	Retries int

	// OnJSON, if set, is called with (args, stdout) for JSON-producing gcloud calls.
	OnJSON func(args []string, stdout string)
}

type ExecResult struct {
	Stdout []byte
	Stderr []byte
	Cmd    string
}

func (r Runner) JSON(ctx context.Context, args ...string) (ExecResult, error) {
	if r.Binary == "" {
		r.Binary = "gcloud"
	}
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = 60 * time.Second
	}

	fullArgs := append([]string{}, args...)
	fullArgs = append(fullArgs, "--format=json")

	var lastErr error
	for attempt := 1; attempt <= max(1, r.Retries); attempt++ {
		cctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()

		cmd := exec.CommandContext(cctx, r.Binary, fullArgs...)
		var out, errb bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &errb

		err := cmd.Run()
		res := ExecResult{
			Stdout: out.Bytes(),
			Stderr: errb.Bytes(),
			Cmd:    fmt.Sprintf("%s %s", r.Binary, strings.Join(fullArgs, " ")),
		}

		if err == nil && len(res.Stdout) > 0 {
			// 🔥 Inventory hook
			if r.OnJSON != nil {
				outStr := string(res.Stdout)
				trim := strings.TrimSpace(outStr)
				if strings.HasPrefix(trim, "{") || strings.HasPrefix(trim, "[") {
					r.OnJSON(fullArgs, outStr)
				}
			}
			// If this gcloud call produced JSON, allow server to capture it for inventory.
			if r.OnJSON != nil {
				outStr := string(res.Stdout)
				trim := strings.TrimSpace(outStr)
				if strings.HasPrefix(trim, "{") || strings.HasPrefix(trim, "[") {
					r.OnJSON(fullArgs, outStr)
				}
			}
			// If this gcloud call produced JSON, allow server to capture it for inventory.
			if r.OnJSON != nil {
				outStr := string(res.Stdout)
				trim := strings.TrimSpace(outStr)
				if strings.HasPrefix(trim, "{") || strings.HasPrefix(trim, "[") {
					r.OnJSON(fullArgs, outStr)
				}
			}

			// If this gcloud call produced JSON, allow server to capture it for inventory.
			if r.OnJSON != nil {
				outStr := string(res.Stdout)
				trim := strings.TrimSpace(outStr)
				if strings.HasPrefix(trim, "{") || strings.HasPrefix(trim, "[") {
					r.OnJSON(fullArgs, outStr)
				}
			}

			return res, nil
		}

		if errors.Is(cctx.Err(), context.DeadlineExceeded) {
			lastErr = fmt.Errorf("gcloud timeout: %s", res.Cmd)
		} else {
			lastErr = fmt.Errorf("gcloud failed: %s | %v | %s", res.Cmd, err, strings.TrimSpace(string(res.Stderr)))
		}
	}
	return ExecResult{}, lastErr
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}
