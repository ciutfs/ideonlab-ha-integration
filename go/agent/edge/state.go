package edge

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/ideonlab/connect/shared/pki"
)

const (
	fileState        = "controller.json"
	fileKey          = "transport.key"
	fileCert         = "transport.crt"
	fileTransportPEM = "transport.pem"
	filePendingKey   = "transport.pending.key"
	fileCA           = "ca.crt"
	fileCredential   = "credential"
	fileToken        = "enrollment.token"
	filePublicPEM    = "public.pem"
	filePublicKey    = "public.key"
	filePublicCert   = "public.crt"
	fileACMEKey      = "acme.key"
	fileACMEReg      = "acme.reg"
	fileDisabled     = "disabled"
	fileStatus       = "status.json"
	dirMode          = 0o700
	secretMode       = 0o600
	certMode         = 0o644
)

// State is the non-secret controller record.
type State struct {
	ControllerID   string    `json:"controller_id"`
	Hostname       string    `json:"hostname"`
	GatewayAddr    string    `json:"gateway_addr"`
	GatewayName    string    `json:"gateway_name"`
	NotAfter       time.Time `json:"transport_not_after"`
	PublicNotAfter time.Time `json:"public_not_after,omitempty"`
}

// Material is everything enrollment persists except the one-time token.
type Material struct {
	State      State
	Credential string
	CertPEM    []byte
	KeyPEM     []byte
	CAPEM      []byte
}

// Prepare creates the state directory with owner-only access.
func Prepare(dir string) error {
	if err := os.MkdirAll(dir, dirMode); err != nil {
		return err
	}
	return os.Chmod(dir, dirMode)
}

// Load reads controller.json. Missing file is not an error: ok is false.
func Load(dir string) (State, bool, error) {
	b, err := os.ReadFile(filepath.Join(dir, fileState))
	if errors.Is(err, os.ErrNotExist) {
		return State{}, false, nil
	}
	if err != nil {
		return State{}, false, err
	}
	var st State
	if err := json.Unmarshal(b, &st); err != nil {
		return State{}, false, err
	}
	// Certificate metadata is derived from the authoritative bundle, never a
	// potentially stale controller.json left by an interrupted update.
	if pair, err := loadTransportPair(dir); err == nil {
		st.NotAfter = pair.Leaf.NotAfter
	}
	if _, until, err := LoadPublic(dir); err == nil {
		st.PublicNotAfter = until
	}
	return st, true, nil
}

// Enrolled reports whether a tunnel can start without another enrollment.
func Enrolled(dir string) bool {
	st, ok, err := Load(dir)
	if err != nil || !ok || st.Hostname == "" || st.GatewayAddr == "" {
		return false
	}
	for _, name := range []string{fileCA, fileCredential} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			return false
		}
	}
	pair, err := loadTransportPair(dir)
	if err != nil {
		return false
	}
	id, err := pki.ControllerID(pair.Leaf)
	if err != nil || id.String() != st.ControllerID {
		return false
	}
	return true
}

func writeState(dir string, st State) error {
	if err := Prepare(dir); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(dir, fileState), append(raw, '\n'), secretMode)
}

// SaveEnrollment writes the tunnel identity. The one-time token is removed
// only after these files are in place.
func SaveEnrollment(dir string, m Material) error {
	if err := Prepare(dir); err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(dir, fileKey), m.KeyPEM, secretMode); err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(dir, fileCert), m.CertPEM, certMode); err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(dir, fileCA), m.CAPEM, certMode); err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(dir, fileCredential), []byte(m.Credential), secretMode); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(m.State, "", "  ")
	if err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(dir, fileState), append(raw, '\n'), secretMode); err != nil {
		return err
	}
	if err := SaveTransport(dir, m.KeyPEM, m.CertPEM, m.State.NotAfter); err != nil {
		return err
	}
	_ = os.Remove(filepath.Join(dir, fileToken))
	return nil
}

// SavePublic replaces the user TLS key and certificate as one bundle.
// A failed caller must not call this: the previous bundle stays in place.
func SavePublic(dir string, keyPEM, certPEM []byte, notAfter time.Time) error {
	if err := Prepare(dir); err != nil {
		return err
	}
	bundle := append(append([]byte{}, keyPEM...), certPEM...)
	if err := writeAtomic(filepath.Join(dir, filePublicPEM), bundle, secretMode); err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(dir, filePublicKey), keyPEM, secretMode); err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(dir, filePublicCert), certPEM, certMode); err != nil {
		return err
	}
	return nil
}

// ReadCredential returns the agent bearer token.
func ReadCredential(dir string) (string, error) {
	b, err := os.ReadFile(filepath.Join(dir, fileCredential))
	if err != nil {
		return "", err
	}
	return string(trimSpace(b)), nil
}

// Reset removes agent secrets and leaves unrelated files, including a
// Home Assistant options.json, in place.
func Reset(dir string) error {
	for _, name := range ownedFiles {
		_ = os.Remove(filepath.Join(dir, name))
		_ = os.Remove(filepath.Join(dir, name+".tmp"))
	}
	return nil
}

var ownedFiles = []string{
	fileState, fileKey, fileCert, fileCA, fileCredential, fileToken,
	filePublicPEM, filePublicKey, filePublicCert, fileACMEKey, fileACMEReg,
	fileDisabled, fileStatus,
	fileTransportPEM, filePendingKey, filePublicRetry, fileTransportRetry,
}

func SetDisabled(dir string, on bool) error {
	path := filepath.Join(dir, fileDisabled)
	if !on {
		err := os.Remove(path)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	return writeAtomic(path, []byte("1\n"), secretMode)
}

func Disabled(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, fileDisabled))
	return err == nil
}

func writeToken(dir, token string) error {
	return writeAtomic(filepath.Join(dir, fileToken), []byte(token), secretMode)
}

func readToken(dir string) (string, error) {
	b, err := os.ReadFile(filepath.Join(dir, fileToken))
	if err != nil {
		return "", err
	}
	return string(trimSpace(b)), nil
}

func loadTransportKey(dir string) (*ecdsa.PrivateKey, error) {
	if pair, err := loadTransportPair(dir); err == nil {
		key, ok := pair.PrivateKey.(*ecdsa.PrivateKey)
		if !ok {
			return nil, errors.New("edge: transport key type")
		}
		return key, nil
	}
	b, err := os.ReadFile(filepath.Join(dir, fileKey))
	if err != nil {
		return nil, err
	}
	return parseECKey(b)
}

func newTransportKey() (*ecdsa.PrivateKey, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	pemBytes, err := marshalKey(key)
	if err != nil {
		return nil, nil, err
	}
	return key, pemBytes, nil
}

func marshalKey(key *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

func parseECKey(raw []byte) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("edge: private key")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("edge: private key")
	}
	return key, nil
}

func csrFromKey(key *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{PublicKey: key.Public()}, key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	_, werr := f.Write(data)
	if werr == nil {
		werr = f.Chmod(mode)
	}
	if werr == nil {
		werr = f.Sync()
	}
	cerr := f.Close()
	if werr != nil {
		_ = os.Remove(tmp)
		return werr
	}
	if cerr != nil {
		_ = os.Remove(tmp)
		return cerr
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	// Make the rename durable as well as its contents (Linux agents use a
	// filesystem-backed state directory, retained outside custom_components).
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func trimSpace(b []byte) []byte {
	for len(b) > 0 && (b[len(b)-1] == '\n' || b[len(b)-1] == '\r' || b[len(b)-1] == ' ') {
		b = b[:len(b)-1]
	}
	return b
}

// WriteStatus persists the local diagnostics snapshot. It has no secrets.
func WriteStatus(dir string, snap Snapshot) error {
	if err := Prepare(dir); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(dir, fileStatus), append(raw, '\n'), certMode)
}

// ReadStatus loads the last snapshot written by a running agent.
func ReadStatus(dir string) (Snapshot, error) {
	b, err := os.ReadFile(filepath.Join(dir, fileStatus))
	if err != nil {
		return Snapshot{}, err
	}
	var snap Snapshot
	if err := json.Unmarshal(b, &snap); err != nil {
		return Snapshot{}, err
	}
	return snap, nil
}
