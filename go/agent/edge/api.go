package edge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Client calls the agent API described by api/openapi.yaml.
// Responses tolerate extra fields. Requests send only documented fields.
type Client struct {
	Base       string
	HTTP       *http.Client
	Credential func() string
}

type remoteConfig struct {
	ControllerID  string    `json:"controller_id"`
	Hostname      string    `json:"hostname"`
	GatewayAddr   string    `json:"gateway_addr"`
	CAPEM         string    `json:"ca_pem"`
	LocalUpstream string    `json:"local_upstream"`
	NotAfter      time.Time `json:"certificate_not_after"`
	MaxStreams    int       `json:"max_streams"`
}

type enrollmentResponse struct {
	ControllerID string    `json:"controller_id"`
	Hostname     string    `json:"hostname"`
	CertPEM      string    `json:"certificate_pem"`
	CAPEM        string    `json:"ca_pem"`
	GatewayAddr  string    `json:"gateway_addr"`
	Credential   string    `json:"agent_credential"`
	NotAfter     time.Time `json:"not_after"`
	Recovered    bool      `json:"recovered"`
}

type apiError struct {
	Status     int
	Code       string
	RetryAfter time.Time
}

func (e *apiError) Error() string {
	if e.Code == "" {
		return fmt.Sprintf("api: http %d", e.Status)
	}
	return e.Code
}

func (c *Client) http() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
}

func (c *Client) Enroll(ctx context.Context, token, csrPEM string) (enrollmentResponse, error) {
	var out enrollmentResponse
	err := c.call(ctx, http.MethodPost, "/api/v1/agent/enroll", "", map[string]string{
		"enrollment_token": token,
		"csr_pem":          csrPEM,
	}, &out, http.StatusOK)
	return out, err
}

func (c *Client) Config(ctx context.Context) (remoteConfig, error) {
	var out remoteConfig
	err := c.call(ctx, http.MethodGet, "/api/v1/agent/config", c.cred(), nil, &out, http.StatusOK)
	return out, err
}

func (c *Client) Heartbeat(ctx context.Context, payload map[string]any) error {
	return c.call(ctx, http.MethodPost, "/api/v1/agent/heartbeat", c.cred(), payload, nil, http.StatusOK)
}

func (c *Client) Rotate(ctx context.Context) (string, error) {
	var out struct {
		Credential string `json:"agent_credential"`
	}
	err := c.call(ctx, http.MethodPost, "/api/v1/agent/credentials/rotate", c.cred(), nil, &out, http.StatusOK)
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(out.Credential, "idl_agent_") || strings.ContainsAny(out.Credential, "\r\n ") {
		return "", errors.New("edge: credential response")
	}
	return out.Credential, nil
}

func (c *Client) Event(ctx context.Context, kind, message string) error {
	return c.call(ctx, http.MethodPost, "/api/v1/agent/events", c.cred(), map[string]string{
		"type":    kind,
		"message": message,
	}, nil, http.StatusOK)
}

func (c *Client) PublishChallenge(ctx context.Context, hostname, token, keyAuthorization string) (string, error) {
	var out struct {
		ID string `json:"id"`
	}
	err := c.call(ctx, http.MethodPost, "/api/v1/agent/acme/challenges", c.cred(), struct {
		Hostname         string `json:"hostname"`
		Token            string `json:"token"`
		KeyAuthorization string `json:"key_authorization"`
	}{
		Hostname:         hostname,
		Token:            token,
		KeyAuthorization: keyAuthorization,
	}, &out, http.StatusCreated)
	return out.ID, err
}

func (c *Client) DeleteChallenge(ctx context.Context, id string) error {
	return c.call(ctx, http.MethodDelete, "/api/v1/agent/acme/challenges/"+id, c.cred(), nil, nil, http.StatusNoContent)
}

func (c *Client) RenewTransport(ctx context.Context, csrPEM string) (string, time.Time, error) {
	var out struct {
		PEM      string    `json:"certificate_pem"`
		NotAfter time.Time `json:"not_after"`
	}
	err := c.call(ctx, http.MethodPost, "/api/v1/agent/certificates/renew", c.cred(), map[string]string{
		"csr_pem": csrPEM,
	}, &out, http.StatusOK)
	return out.PEM, out.NotAfter, err
}

func (c *Client) cred() string {
	if c.Credential == nil {
		return ""
	}
	return c.Credential()
}

func (c *Client) call(ctx context.Context, method, path, bearer string, body any, dest any, want int) error {
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.Base, "/")+path, rdr)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("User-Agent", "ideonlab-agent/"+Version)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	res, err := c.http().Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	payload, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return err
	}
	if res.StatusCode != want {
		return &apiError{Status: res.StatusCode, Code: errorCode(payload), RetryAfter: retryAfter(res.Header.Get("Retry-After"), time.Now())}
	}
	if dest == nil || len(bytes.TrimSpace(payload)) == 0 {
		return nil
	}
	return json.Unmarshal(payload, dest)
}

func errorCode(payload []byte) string {
	var body struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(payload, &body); err != nil {
		return ""
	}
	return body.Error.Code
}

func codeOf(err error) string {
	var api *apiError
	if errors.As(err, &api) {
		return api.Code
	}
	return ""
}
