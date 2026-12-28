package dms

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ExecResult captures the outcome of running a command inside the DMS container.
type ExecResult struct {
	ExitCode int    `json:"exit_code"`
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
}

// ServiceStatus represents a single supervisorctl-managed service inside DMS.
type ServiceStatus struct {
	Name   string `json:"name"`
	State  string `json:"state"`
	Detail string `json:"detail,omitempty"`
}

// ExecClient runs scoped, parameterized commands inside the DMS container via
// docker-socket-proxy (tcp://...) or unix:///var/run/docker.sock.
type ExecClient struct {
	ContainerName string
	BaseURL       string
	HTTPClient    *http.Client
	Timeout       time.Duration
}

// NewExecClient creates a lightweight Docker Engine HTTP client.
func NewExecClient(dockerHost, containerName string, timeout time.Duration) (*ExecClient, error) {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	if containerName == "" {
		containerName = "mailserver"
	}

	transport := &http.Transport{
		MaxIdleConns:    10,
		IdleConnTimeout: 30 * time.Second,
	}
	baseURL := "http://localhost"

	if strings.HasPrefix(dockerHost, "unix://") {
		sockPath := strings.TrimPrefix(dockerHost, "unix://")
		transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sockPath)
		}
	} else {
		raw := dockerHost
		if strings.HasPrefix(raw, "tcp://") {
			raw = "http://" + strings.TrimPrefix(raw, "tcp://")
		}
		u, err := url.Parse(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid DOCKER_HOST %q: %w", dockerHost, err)
		}
		baseURL = strings.TrimRight(u.String(), "/")
	}

	return &ExecClient{
		ContainerName: containerName,
		BaseURL:       baseURL,
		HTTPClient:    &http.Client{Transport: transport, Timeout: timeout},
		Timeout:       timeout,
	}, nil
}

// Exec creates, starts, and inspects a Docker exec instance using parameterized args.
func (e *ExecClient) Exec(ctx context.Context, cmd []string) (*ExecResult, error) {
	if len(cmd) == 0 {
		return nil, fmt.Errorf("empty command")
	}
	ctx, cancel := context.WithTimeout(ctx, e.Timeout)
	defer cancel()

	// 1. Create exec instance
	createBody, err := json.Marshal(map[string]any{
		"AttachStdout": true,
		"AttachStderr": true,
		"Tty":          false,
		"Cmd":          cmd,
	})
	if err != nil {
		return nil, err
	}

	createURL := fmt.Sprintf("%s/containers/%s/exec", e.BaseURL, url.PathEscape(e.ContainerName))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, createURL, bytes.NewReader(createBody))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := e.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("docker exec create: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("docker exec create failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var created struct {
		ID string `json:"Id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil || created.ID == "" {
		return nil, fmt.Errorf("decode exec create response: %w", err)
	}

	// 2. Start exec instance and read multiplexed stdout/stderr
	startBody := bytes.NewReader([]byte(`{"Detach":false,"Tty":false}`))
	startURL := fmt.Sprintf("%s/exec/%s/start", e.BaseURL, url.PathEscape(created.ID))
	startReq, err := http.NewRequestWithContext(ctx, http.MethodPost, startURL, startBody)
	if err != nil {
		return nil, err
	}
	startReq.Header.Set("Content-Type", "application/json")

	startResp, err := e.HTTPClient.Do(startReq)
	if err != nil {
		return nil, fmt.Errorf("docker exec start: %w", err)
	}
	defer startResp.Body.Close()

	if startResp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(startResp.Body, 4096))
		return nil, fmt.Errorf("docker exec start failed (%d): %s", startResp.StatusCode, strings.TrimSpace(string(body)))
	}

	stdout, stderr, err := demuxDockerStream(startResp.Body)
	if err != nil {
		return nil, fmt.Errorf("demux exec output: %w", err)
	}

	// 3. Inspect exec instance for exit code
	inspectURL := fmt.Sprintf("%s/exec/%s/json", e.BaseURL, url.PathEscape(created.ID))
	inspectReq, err := http.NewRequestWithContext(ctx, http.MethodGet, inspectURL, nil)
	if err != nil {
		return nil, err
	}
	inspectResp, err := e.HTTPClient.Do(inspectReq)
	if err != nil {
		return nil, fmt.Errorf("docker exec inspect: %w", err)
	}
	defer inspectResp.Body.Close()

	var inspected struct {
		ExitCode int `json:"ExitCode"`
	}
	if err := json.NewDecoder(inspectResp.Body).Decode(&inspected); err != nil {
		return nil, fmt.Errorf("decode exec inspect: %w", err)
	}

	return &ExecResult{
		ExitCode: inspected.ExitCode,
		Stdout:   stdout,
		Stderr:   stderr,
	}, nil
}

// demuxDockerStream parses Docker's 8-byte framed stdout/stderr stream.
func demuxDockerStream(r io.Reader) (string, string, error) {
	var stdout, stderr bytes.Buffer
	header := make([]byte, 8)

	for {
		_, err := io.ReadFull(r, header)
		if err == io.EOF {
			break
		}
		if err != nil {
			// Fallback if proxy returned unframed plain text
			if stdout.Len() == 0 && stderr.Len() == 0 {
				rest, _ := io.ReadAll(r)
				return string(append(header, rest...)), "", nil
			}
			return stdout.String(), stderr.String(), err
		}

		streamType := header[0]
		size := binary.BigEndian.Uint32(header[4:8])
		if size == 0 {
			continue
		}

		var dst io.Writer = &stdout
		if streamType == 2 {
			dst = &stderr
		}
		if _, err := io.CopyN(dst, r, int64(size)); err != nil {
			return stdout.String(), stderr.String(), err
		}
	}
	return stdout.String(), stderr.String(), nil
}

// Healthcheck runs DMS's built-in dms-healthcheck script.
func (e *ExecClient) Healthcheck(ctx context.Context) (bool, error) {
	res, err := e.Exec(ctx, []string{"dms-healthcheck"})
	if err != nil {
		return false, err
	}
	return res.ExitCode == 0, nil
}

// SupervisorStatus returns all supervisorctl service states inside DMS.
func (e *ExecClient) SupervisorStatus(ctx context.Context) ([]ServiceStatus, error) {
	res, err := e.Exec(ctx, []string{"supervisorctl", "status"})
	if err != nil {
		return nil, err
	}
	lines := strings.Split(strings.TrimSpace(res.Stdout), "\n")
	out := make([]ServiceStatus, 0, len(lines))
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		detail := ""
		if len(fields) > 2 {
			detail = strings.Join(fields[2:], " ")
		}
		out = append(out, ServiceStatus{
			Name:   fields[0],
			State:  fields[1],
			Detail: detail,
		})
	}
	return out, nil
}

// Setup runs DMS's in-container `setup` CLI with parameterized arguments.
func (e *ExecClient) Setup(ctx context.Context, args ...string) (*ExecResult, error) {
	cmd := append([]string{"setup"}, args...)
	return e.Exec(ctx, cmd)
}

// Doveadm runs `doveadm` with parameterized arguments.
func (e *ExecClient) Doveadm(ctx context.Context, args ...string) (*ExecResult, error) {
	cmd := append([]string{"doveadm"}, args...)
	return e.Exec(ctx, cmd)
}

// Postqueue runs `postqueue` with parameterized arguments.
func (e *ExecClient) Postqueue(ctx context.Context, args ...string) (*ExecResult, error) {
	cmd := append([]string{"postqueue"}, args...)
	return e.Exec(ctx, cmd)
}

// Postsuper runs `postsuper` with parameterized arguments.
func (e *ExecClient) Postsuper(ctx context.Context, args ...string) (*ExecResult, error) {
	cmd := append([]string{"postsuper"}, args...)
	return e.Exec(ctx, cmd)
}
