package edge

import (
	"net/http/httptest"
	"testing"
)

// TestManagementAllowedFailClosed proves a non-loopback management listener
// cannot be opened by a malformed ingress allow value: invalid allow lists
// must fail closed to loopback-only access.
func TestManagementAllowedFailClosed(t *testing.T) {
	cases := []struct {
		name    string
		addr    string
		allow   string
		token   string
		wantErr bool
	}{
		{"loopback", "127.0.0.1:8099", "", "", false},
		{"loopback ipv6", "[::1]:8099", "", "", false},
		{"valid allow", "0.0.0.0:8099", "172.30.32.2", "", false},
		{"valid token", "0.0.0.0:8099", "", "secret", false},
		{"invalid allow", "0.0.0.0:8099", "172.30.32.2/24", "", true},
		{"garbage allow", "0.0.0.0:8099", "not-an-ip", "", true},
		{"invalid allow with token", "0.0.0.0:8099", "oops", "secret", true},
		{"nothing", "0.0.0.0:8099", "", "", true},
		{"bad addr", "no-port", "", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := managementAllowed(tc.addr, tc.allow, tc.token)
			if (err != nil) != tc.wantErr {
				t.Fatalf("managementAllowed(%q,%q,%q) err=%v wantErr=%v", tc.addr, tc.allow, tc.token, err, tc.wantErr)
			}
		})
	}
}

// TestAuthorizedInvalidAllowRequiresToken proves an invalid IngressAllow never
// bypasses the management token check at request time.
func TestAuthorizedInvalidAllowRequiresToken(t *testing.T) {
	a := &Agent{cfg: Config{IngressAllow: "not-an-ip", ManagementToken: "tok"}}
	r := httptest.NewRequest("GET", "/api/status", nil)
	if a.authorized(r) {
		t.Fatal("invalid allow bypassed token auth")
	}
	r.Header.Set("X-Management-Token", "tok")
	if !a.authorized(r) {
		t.Fatal("valid token rejected")
	}
	a.cfg.IngressAllow = "172.30.32.2"
	r2 := httptest.NewRequest("GET", "/api/status", nil)
	if !a.authorized(r2) {
		t.Fatal("valid ingress allow should pass (IP filter enforced by listener)")
	}
}

// TestNewRejectsInvalidIngressAllow proves construction fails closed before any
// listener starts.
func TestNewRejectsInvalidIngressAllow(t *testing.T) {
	dir := t.TempDir()
	_, err := New(Config{
		StateDir:       dir,
		APIURL:         "http://127.0.0.1:1",
		Upstream:       "http://127.0.0.1:8123",
		ManagementAddr: "0.0.0.0:18099",
		IngressAllow:   "172.30.32.0/24",
	})
	if err == nil {
		t.Fatal("New accepted an invalid ingress allow on a non-loopback listener")
	}
}