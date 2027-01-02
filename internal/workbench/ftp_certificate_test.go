package workbench

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"motty/internal/desktop/pins"
	"motty/internal/ftpclient"
	"motty/internal/sshconn"
)

func newFTPCertificateTestConn(store *pins.Store) *ftpConn {
	ctx, cancel := context.WithCancel(context.Background())
	return &ftpConn{
		ctx: ctx, cancel: cancel, trusted: map[string]bool{},
		certs:  store,
		status: sshconn.Status{Version: 1, Phase: sshconn.PhaseConnecting},
	}
}

func waitForFTPCertificatePrompt(t *testing.T, conn *ftpConn) sshconn.Status {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if status := conn.Status(); status.Phase == sshconn.PhaseHostKeyPrompt {
			return status
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("timed out waiting for the FTPS certificate prompt")
	return sshconn.Status{}
}

func startFTPCertificateTestQuestion(t *testing.T, conn *ftpConn, address string, der []byte) (sshconn.Status, <-chan error) {
	t.Helper()
	result := make(chan error, 1)
	go func() { result <- conn.verifyCertificate(address, der) }()
	return waitForFTPCertificatePrompt(t, conn), result
}

func awaitFTPCertificateTestResult(t *testing.T, result <-chan error) error {
	t.Helper()
	select {
	case err := <-result:
		return err
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for the FTPS certificate decision")
		return nil
	}
}

func TestFTPCertificateFirstUseCanBeTrustedOnce(t *testing.T) {
	store := pins.New(filepath.Join(t.TempDir(), "rdp_certificates"))
	conn := newFTPCertificateTestConn(store)
	t.Cleanup(conn.cancel)
	address := "192.168.1.5:2121"
	certificate := []byte("MiXplorer FTPS certificate")
	status, result := startFTPCertificateTestQuestion(t, conn, address, certificate)
	if status.HostKey.Type != ftpCertificateType || status.HostKey.Address != address {
		t.Fatalf("certificate question = %+v", status.HostKey)
	}
	if status.HostKey.Fingerprint != pins.Fingerprint(certificate) || status.HostKey.Changed || len(status.HostKey.Known) != 0 {
		t.Fatalf("first-use certificate question = %+v", status.HostKey)
	}
	conn.TrustHostKey(false)
	if err := awaitFTPCertificateTestResult(t, result); err != nil {
		t.Fatalf("trust once: %v", err)
	}
	if err := conn.verifyCertificate(address, certificate); err != nil {
		t.Fatalf("trusted certificate asked again: %v", err)
	}
	if conn.certAsked != 1 {
		t.Fatalf("certificate prompts = %d, want 1", conn.certAsked)
	}
	if got, err := store.Lookup(pins.Endpoint{Protocol: pins.FTP, Address: address}); err != nil || got != "" {
		t.Fatalf("connect-once saved a pin: %q, %v", got, err)
	}
}

func TestFTPCertificateCanBeSavedAndReused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rdp_certificates")
	store := pins.New(path)
	conn := newFTPCertificateTestConn(store)
	t.Cleanup(conn.cancel)
	address := "192.168.1.5:2121"
	certificate := []byte("MiXplorer FTPS certificate")
	_, result := startFTPCertificateTestQuestion(t, conn, address, certificate)
	conn.TrustHostKey(true)
	if err := awaitFTPCertificateTestResult(t, result); err != nil {
		t.Fatalf("trust and save: %v", err)
	}
	want := pins.Fingerprint(certificate)
	if got, err := store.Lookup(pins.Endpoint{Protocol: pins.FTP, Address: address}); err != nil || got != want {
		t.Fatalf("saved FTPS pin = %q, %v; want %q", got, err, want)
	}
	reopened := newFTPCertificateTestConn(pins.New(path))
	t.Cleanup(reopened.cancel)
	if err := reopened.verifyCertificate(address, certificate); err != nil {
		t.Fatalf("saved FTPS pin was not trusted: %v", err)
	}
	if reopened.certAsked != 0 {
		t.Fatalf("saved FTPS pin prompted %d times", reopened.certAsked)
	}
}

func TestFTPChangedCertificateWarnsAndRejectKeepsPin(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rdp_certificates")
	store := pins.New(path)
	address := "192.168.1.5:2121"
	endpoint := pins.Endpoint{Protocol: pins.FTP, Address: address}
	oldCertificate := []byte("old FTPS certificate")
	oldFingerprint := pins.Fingerprint(oldCertificate)
	if err := store.Remember(endpoint, oldFingerprint, ""); err != nil {
		t.Fatal(err)
	}
	conn := newFTPCertificateTestConn(store)
	t.Cleanup(conn.cancel)
	newCertificate := []byte("new FTPS certificate")
	status, result := startFTPCertificateTestQuestion(t, conn, address, newCertificate)
	if !status.HostKey.Changed || len(status.HostKey.Known) != 1 || status.HostKey.Known[0] != oldFingerprint {
		t.Fatalf("changed certificate question = %+v", status.HostKey)
	}
	conn.RejectHostKey()
	err := awaitFTPCertificateTestResult(t, result)
	if !errors.Is(err, sshconn.ErrHostKeyRejected) || !strings.Contains(err.Error(), oldFingerprint) || !strings.Contains(err.Error(), pins.Fingerprint(newCertificate)) {
		t.Fatalf("reject error = %v, want ErrHostKeyRejected with both fingerprints", err)
	}
	if got, err := store.Lookup(endpoint); err != nil || got != oldFingerprint {
		t.Fatalf("reject changed saved pin: %q, %v; want %q", got, err, oldFingerprint)
	}
}

func TestFTPChangedCertificateCanBeUpdated(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rdp_certificates")
	store := pins.New(path)
	address := "192.168.1.5:2121"
	endpoint := pins.Endpoint{Protocol: pins.FTP, Address: address}
	oldFingerprint := pins.Fingerprint([]byte("old FTPS certificate"))
	if err := store.Remember(endpoint, oldFingerprint, ""); err != nil {
		t.Fatal(err)
	}
	conn := newFTPCertificateTestConn(store)
	t.Cleanup(conn.cancel)
	certificate := []byte("new FTPS certificate")
	status, result := startFTPCertificateTestQuestion(t, conn, address, certificate)
	if !status.HostKey.Changed || len(status.HostKey.Known) != 1 || status.HostKey.Known[0] != oldFingerprint {
		t.Fatalf("changed certificate question = %+v", status.HostKey)
	}
	conn.TrustHostKey(true)
	if err := awaitFTPCertificateTestResult(t, result); err != nil {
		t.Fatalf("update certificate: %v", err)
	}
	if got, err := store.Lookup(endpoint); err != nil || got != pins.Fingerprint(certificate) {
		t.Fatalf("updated FTPS pin = %q, %v", got, err)
	}
}

func TestFTPCertificatePromptOpensHostKeyDialog(t *testing.T) {
	state := newTestState(t, testOptions(t))
	store := pins.New(filepath.Join(filepath.Dir(state.options.KnownHostsPath), rdpCertificatesFile))
	conn := newFTPCertificateTestConn(store)
	host := Host{Protocol: protocolFTP, Address: "192.168.1.5", Port: 2121, User: "Admin", FTPMode: ftpclient.TLSImplicit}
	host.finish()
	session := Session{ID: state.nextSessionID, host: host, conn: conn, term: newTerminalWithScrollback(80, 24, 1000),
		endpoint: sshconn.Endpoint{Host: host.Address, Port: host.Port, User: host.User}}
	state.nextSessionID++
	state.sessions = append(state.sessions, session)
	address := "192.168.1.5:2121"
	result := make(chan error, 1)
	go func() { result <- conn.verifyCertificate(address, []byte("MiXplorer FTPS certificate")) }()
	waitUntil(t, state, "FTPS certificate host key dialog", func() bool { return state.modal == modalHostKey })
	if state.modalSession != session.ID {
		t.Fatalf("certificate dialog session = %d, want %d", state.modalSession, session.ID)
	}
	if !strings.Contains(state.hostKeyDescription, address) {
		t.Fatalf("certificate dialog description = %q, want address %q", state.hostKeyDescription, address)
	}
	prompt := state.promptSession()
	if prompt == nil || prompt.hostKey.Type != ftpCertificateType || prompt.hostKey.Fingerprint != pins.Fingerprint([]byte("MiXplorer FTPS certificate")) {
		t.Fatalf("certificate dialog identity = %+v", prompt)
	}
	state.clickHostKey(hitHostKeyOnce)
	if err := awaitFTPCertificateTestResult(t, result); err != nil {
		t.Fatalf("trust once from dialog: %v", err)
	}
	waitUntil(t, state, "FTPS connection to leave the prompt", func() bool { return state.sessions[0].phase == sshconn.PhaseConnecting })
}

func TestFTPConcurrentCertificateQuestionsAreSerialized(t *testing.T) {
	store := pins.New(filepath.Join(t.TempDir(), "rdp_certificates"))
	conn := newFTPCertificateTestConn(store)
	t.Cleanup(conn.cancel)
	address := "192.168.1.5:2121"
	firstCertificate := []byte("first FTPS certificate")
	secondCertificate := []byte("second FTPS certificate")
	firstResult := make(chan error, 1)
	go func() { firstResult <- conn.verifyCertificate(address, firstCertificate) }()
	first := waitForFTPCertificatePrompt(t, conn)
	if first.HostKey.Fingerprint != pins.Fingerprint(firstCertificate) {
		t.Fatalf("first certificate question = %+v", first.HostKey)
	}
	secondResult := make(chan error, 1)
	go func() { secondResult <- conn.verifyCertificate(address, secondCertificate) }()
	time.Sleep(20 * time.Millisecond)
	conn.TrustHostKey(false)
	if err := awaitFTPCertificateTestResult(t, firstResult); err != nil {
		t.Fatalf("first certificate: %v", err)
	}
	second := waitForFTPCertificatePrompt(t, conn)
	if second.HostKey.Fingerprint != pins.Fingerprint(secondCertificate) {
		t.Fatalf("second certificate question = %+v", second.HostKey)
	}
	conn.TrustHostKey(false)
	if err := awaitFTPCertificateTestResult(t, secondResult); err != nil {
		t.Fatalf("second certificate: %v", err)
	}
	if conn.certAsked != 2 {
		t.Fatalf("certificate prompts = %d, want 2", conn.certAsked)
	}
}

func TestFTPConcurrentSameCertificatePromptsOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rdp_certificates")
	store := pins.New(path)
	conn := newFTPCertificateTestConn(store)
	t.Cleanup(conn.cancel)
	address := "192.168.1.5:2121"
	certificate := []byte("one FTPS certificate")
	firstResult := make(chan error, 1)
	go func() { firstResult <- conn.verifyCertificate(address, certificate) }()
	waitForFTPCertificatePrompt(t, conn)
	secondResult := make(chan error, 1)
	go func() { secondResult <- conn.verifyCertificate(address, certificate) }()
	time.Sleep(20 * time.Millisecond)
	conn.TrustHostKey(true)
	if err := awaitFTPCertificateTestResult(t, firstResult); err != nil {
		t.Fatalf("first certificate: %v", err)
	}
	if err := awaitFTPCertificateTestResult(t, secondResult); err != nil {
		t.Fatalf("second certificate: %v", err)
	}
	if conn.certAsked != 1 {
		t.Fatalf("certificate prompts = %d, want 1", conn.certAsked)
	}
	if got, err := store.Lookup(pins.Endpoint{Protocol: pins.FTP, Address: address}); err != nil || got != pins.Fingerprint(certificate) {
		t.Fatalf("saved FTPS pin = %q, %v", got, err)
	}
}

func TestFTPCertificatePromptRestoresConnectedStatus(t *testing.T) {
	store := pins.New(filepath.Join(t.TempDir(), "rdp_certificates"))
	conn := newFTPCertificateTestConn(store)
	t.Cleanup(conn.cancel)
	conn.mu.Lock()
	conn.status.Phase = sshconn.PhaseConnected
	conn.status.Method = "ftp"
	conn.mu.Unlock()
	status, result := startFTPCertificateTestQuestion(t, conn, "192.168.1.5:2121", []byte("renewed FTPS certificate"))
	if status.Phase != sshconn.PhaseHostKeyPrompt {
		t.Fatalf("prompt phase = %v", status.Phase)
	}
	conn.TrustHostKey(false)
	if err := awaitFTPCertificateTestResult(t, result); err != nil {
		t.Fatalf("renewed certificate: %v", err)
	}
	got := conn.Status()
	if got.Phase != sshconn.PhaseConnected || got.Method != "ftp" {
		t.Fatalf("status after certificate prompt = %+v, want connected", got)
	}
}

func TestFTPCertificateCancelClearsPrompt(t *testing.T) {
	store := pins.New(filepath.Join(t.TempDir(), "rdp_certificates"))
	conn := newFTPCertificateTestConn(store)
	result := make(chan error, 1)
	go func() { result <- conn.verifyCertificate("192.168.1.5:2121", []byte("pending FTPS certificate")) }()
	waitForFTPCertificatePrompt(t, conn)
	conn.Cancel()
	if err := awaitFTPCertificateTestResult(t, result); !errors.Is(err, sshconn.ErrCanceled) {
		t.Fatalf("cancel error = %v, want ErrCanceled", err)
	}
	if got := conn.Status(); got.Phase != sshconn.PhaseClosed {
		t.Fatalf("status after cancel = %+v, want closed", got)
	}
	conn.mu.Lock()
	asking := conn.certAsking
	conn.mu.Unlock()
	if asking {
		t.Fatal("cancel left the certificate prompt active")
	}
}
