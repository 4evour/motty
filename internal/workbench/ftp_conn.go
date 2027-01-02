package workbench

import (
	"context"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strconv"
	"sync"

	"motty/internal/desktop/pins"
	"motty/internal/ftpclient"
	"motty/internal/sftpclient"
	"motty/internal/sshconn"
)

// An FTP host has no shell to run, no host key to trust and no port to forward:
// its whole session is the file manager's. ftpConn is the connection such a
// window dials. It publishes the same status an SSH transport does, so the
// connect page, its password prompt and its retry button all work unchanged, and
// it answers OpenSFTP with a file backend that speaks FTP.
//
// One connection is not one FTP session. A server takes one command at a time on
// its control connection, so a panel that lists a folder while a file uploads
// needs two, which is what every FTP client has done since the protocol began:
// each backend the window opens dials a session of its own and keeps it until the
// panel gives it back.

// errFTPTerminal is what an FTP host says to a request for a shell.
var errFTPTerminal = errors.New("workbench: an FTP host has no terminal")

const ftpCertificateType = "FTPS certificate (X.509)"

type ftpConn struct {
	host   Host
	notify func()
	open   func(context.Context, Host, string) (*ftpclient.Client, error)

	answers chan []string
	ctx     context.Context
	cancel  context.CancelFunc

	certMu       sync.Mutex // serializes certificate questions from parallel sessions
	mu           sync.Mutex
	status       sshconn.Status
	sessions     []*ftpclient.Client
	initial      *ftpclient.Client
	password     string
	certs        *pins.Store
	identityFile string
	trusted      map[string]bool // accepted for this FTP connection, including connect-once choices
	certAnswers  chan certReply
	certAsking   bool
	certAsked    int
	// attempt and prompt number the questions this connection has published, the
	// way an SSH transport's do: the window tells a fresh question from the answer
	// it already gave by the prompt number alone.
	attempt int
	prompt  uint64
}

// newFTPConn starts the login and returns at once, the way a Telnet or serial
// tab's connection does.
func (state *State) newFTPConn(host Host, notify func()) *ftpConn {
	host.User = state.login(host)
	needsPassword := host.User != "anonymous" || host.linkPassword != ""
	host.linkPassword = ""
	ctx, cancel := context.WithCancel(context.Background())
	conn := &ftpConn{host: host, notify: notify, ctx: ctx, cancel: cancel,
		answers: make(chan []string, 1), trusted: map[string]bool{},
		status: sshconn.Status{Version: 1, Phase: sshconn.PhaseConnecting,
			Endpoint: sshconn.Endpoint{Host: host.Address, Port: host.Port, User: state.login(host)}}}
	if state.options.KnownHostsPath != "" {
		conn.identityFile = filepath.Join(filepath.Dir(state.options.KnownHostsPath), rdpCertificatesFile)
		conn.certs = pins.New(conn.identityFile)
	}
	conn.open = state.openFTP
	if conn.open == nil {
		conn.open = state.ftpDialer(host, conn.verifyCertificate)
	}
	go conn.run(needsPassword)
	return conn
}

// Freeze the proxy and timeout on the UI thread for control and data sockets.
func (state *State) ftpDialer(host Host, verify func(address string, der []byte) error) func(context.Context, Host, string) (*ftpclient.Client, error) {
	var proxy *sshconn.Proxy
	if state.options.DialDirect == nil {
		proxy = state.proxyForHost(host)
	}
	return state.hostCatalog.ftpDialerWithVerify(host, proxy, state.options.DialDirect, verify)
}

func (catalog *hostCatalog) ftpDialer(host Host, proxy *sshconn.Proxy, direct func(context.Context, string, string) (net.Conn, error)) func(context.Context, Host, string) (*ftpclient.Client, error) {
	return catalog.ftpDialerWithVerify(host, proxy, direct, nil)
}

func (catalog *hostCatalog) ftpDialerWithVerify(host Host, proxy *sshconn.Proxy, direct func(context.Context, string, string) (net.Conn, error), verify func(address string, der []byte) error) func(context.Context, Host, string) (*ftpclient.Client, error) {
	config := ftpclient.Config{
		Address:           net.JoinHostPort(host.Address, strconv.Itoa(int(host.Port))),
		User:              host.User,
		TLS:               host.FTPMode,
		Encoding:          host.Encoding,
		Timeout:           catalog.connectionTimeout,
		VerifyCertificate: verify,
	}
	if direct != nil {
		config.Dialer = func(ctx context.Context, address string) (net.Conn, error) { return direct(ctx, "tcp", address) }
	} else if proxy.Uses(config.Address) {
		timeout := config.Timeout
		config.Dialer = func(ctx context.Context, address string) (net.Conn, error) {
			return proxy.DialAs(ctx, timeout, address, host.User)
		}
	}
	return func(ctx context.Context, _ Host, password string) (*ftpclient.Client, error) {
		c := config
		c.Password = password
		return ftpclient.Dial(ctx, c)
	}
}

// verifyCertificate asks before trusting an FTPS certificate that normal
// verification rejected. A saved pin passes without asking; a changed
// certificate warns with the previous fingerprint unless the user updates it.
func (conn *ftpConn) verifyCertificate(address string, der []byte) error {
	endpoint := pins.Endpoint{Protocol: pins.FTP, Address: address}
	fingerprint := pins.Fingerprint(der)
	trustedName := endpoint.String() + "\x00" + fingerprint
	previous, trusted, err := conn.certificateTrust(endpoint, fingerprint, trustedName)
	if err != nil || trusted {
		return err
	}
	conn.certMu.Lock()
	defer conn.certMu.Unlock()
	previous, trusted, err = conn.certificateTrust(endpoint, fingerprint, trustedName)
	if err != nil || trusted {
		return err
	}
	info := sshconn.HostKeyInfo{Address: address, Type: ftpCertificateType, Fingerprint: fingerprint, File: conn.identityFile, Changed: previous != ""}
	if previous != "" {
		info.Known = []string{previous}
	}
	answers := make(chan certReply, 1)
	conn.mu.Lock()
	if conn.ctx.Err() != nil {
		conn.mu.Unlock()
		return sshconn.ErrCanceled
	}
	previousStatus := conn.status
	cancelPrompt := func() {
		conn.mu.Lock()
		defer conn.mu.Unlock()
		if !conn.certAsking || conn.certAnswers != answers {
			return
		}
		conn.certAsking, conn.certAnswers = false, nil
		if conn.status.Phase != sshconn.PhaseHostKeyPrompt {
			return
		}
		next := previousStatus
		next.Version = conn.status.Version + 1
		next.Err = sshconn.ErrCanceled
		conn.status = next
	}
	conn.certAsked++
	conn.prompt++
	conn.certAsking = true
	conn.certAnswers = answers
	conn.status.Version++
	conn.status.Phase = sshconn.PhaseHostKeyPrompt
	conn.status.Err = nil
	conn.status.Prompt = conn.prompt
	conn.status.Attempt = conn.certAsked
	conn.status.Questions = nil
	conn.status.HostKey = info
	conn.mu.Unlock()
	if conn.notify != nil {
		conn.notify()
	}
	var reply certReply
	select {
	case reply = <-answers:
	case <-conn.ctx.Done():
		cancelPrompt()
		if conn.notify != nil {
			conn.notify()
		}
		return sshconn.ErrCanceled
	}
	conn.mu.Lock()
	if conn.ctx.Err() != nil {
		conn.mu.Unlock()
		cancelPrompt()
		if conn.notify != nil {
			conn.notify()
		}
		return sshconn.ErrCanceled
	}
	conn.certAsking = false
	conn.certAnswers = nil
	rejectedKey := conn.status.HostKey
	next := previousStatus
	next.Version = conn.status.Version + 1
	if !reply.accept {
		next.HostKey = rejectedKey
	}
	conn.status = next
	conn.mu.Unlock()
	if conn.notify != nil {
		conn.notify()
	}
	if !reply.accept {
		if previous != "" {
			return fmt.Errorf("%w: FTPS certificate changed; previously trusted %s, presented %s", sshconn.ErrHostKeyRejected, previous, fingerprint)
		}
		return sshconn.ErrHostKeyRejected
	}
	if reply.save {
		if conn.certs == nil {
			return errors.New("server identity store is unavailable")
		}
		if err := conn.certs.Remember(endpoint, fingerprint, previous); err != nil {
			return fmt.Errorf("remembering the server identity: %w", err)
		}
	}
	conn.mu.Lock()
	conn.trusted[trustedName] = true
	conn.mu.Unlock()
	return nil
}

// certificateTrust checks the per-connection trust and the saved pin. It
// returns the previous pin (if any) when this certificate still needs a
// decision.
func (conn *ftpConn) certificateTrust(endpoint pins.Endpoint, fingerprint, trustedName string) (string, bool, error) {
	conn.mu.Lock()
	known := conn.trusted[trustedName]
	conn.mu.Unlock()
	if known {
		return "", true, nil
	}
	if conn.certs == nil {
		return "", false, nil
	}
	pinned, err := conn.certs.Lookup(endpoint)
	if err != nil {
		return "", false, fmt.Errorf("reading the trusted server identities: %w", err)
	}
	if pinned == fingerprint {
		conn.mu.Lock()
		conn.trusted[trustedName] = true
		conn.mu.Unlock()
		return "", true, nil
	}
	return pinned, false, nil
}

func (conn *ftpConn) run(needsPassword bool) {
	if needsPassword && !conn.ask() {
		return
	}
	for {
		session, err := conn.open(conn.ctx, conn.host, conn.secret())
		if err == nil {
			// Hand the authenticated control socket to the first browser. A
			// listing should not cost a second login or consume a second ticket.
			conn.mu.Lock()
			if conn.ctx.Err() != nil {
				conn.mu.Unlock()
				_ = session.Close()
				return
			}
			conn.initial = session
			conn.sessions = append(conn.sessions, session)
			conn.mu.Unlock()
			conn.publish(sshconn.PhaseConnected, nil)
			return
		}
		if conn.ctx.Err() != nil {
			return
		}
		if !errors.Is(err, ftpclient.ErrLogin) {
			conn.publish(sshconn.PhaseFailed, err)
			return
		}
		// A refused password is the one question an FTP server asks. The window
		// answers it the way it answers a remote desktop's.
		if !conn.ask() {
			return
		}
	}
}

func (conn *ftpConn) secret() string {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	return conn.password
}

// publish reports a phase the window can act on.
func (conn *ftpConn) publish(phase sshconn.Phase, err error) {
	conn.mu.Lock()
	if conn.ctx.Err() != nil {
		conn.mu.Unlock()
		return
	}
	conn.status.Version++
	conn.status.Phase = phase
	conn.status.Err = err
	if phase == sshconn.PhaseConnected {
		conn.status.Method = "ftp"
	}
	conn.mu.Unlock()
	if conn.notify != nil {
		conn.notify()
	}
}

// ask raises the password question and waits for the window's answer.
func (conn *ftpConn) ask() bool {
	conn.mu.Lock()
	if conn.ctx.Err() != nil {
		conn.mu.Unlock()
		return false
	}
	conn.attempt++
	conn.prompt++
	conn.status.Version++
	conn.status.Phase = sshconn.PhasePasswordPrompt
	conn.status.Err = nil
	conn.status.Attempt = conn.attempt
	conn.status.Prompt = conn.prompt
	conn.status.Questions = []sshconn.Question{{Secret: true}}
	conn.mu.Unlock()
	if conn.notify != nil {
		conn.notify()
	}
	select {
	case answers := <-conn.answers:
		if len(answers) == 0 {
			return false
		}
		conn.mu.Lock()
		if conn.ctx.Err() != nil {
			conn.mu.Unlock()
			return false
		}
		conn.password = answers[0]
		conn.status.Version++
		conn.status.Phase = sshconn.PhaseConnecting
		conn.status.Questions = nil
		conn.mu.Unlock()
		return true
	case <-conn.ctx.Done():
		return false
	}
}

// OpenSFTP opens the files behind the account. The backend dials its own session
// on first use and gives it up when the panel closes it, so a listing and a
// transfer never wait on each other.
func (conn *ftpConn) OpenSFTP() (sftpclient.Remote, error) {
	password := conn.secret()
	open := func() (sftpclient.FTPAccount, error) {
		conn.mu.Lock()
		first := conn.initial
		conn.initial = nil
		conn.mu.Unlock()
		if first != nil {
			return first, nil
		}
		session, err := conn.open(conn.ctx, conn.host, password)
		if err != nil {
			return nil, err
		}
		if !conn.track(session) {
			_ = session.Close()
			return nil, net.ErrClosed
		}
		return session, nil
	}
	return sftpclient.OpenFTP(open, conn.host.Encoding), nil
}

// track remembers a session so the end of the connection can close what the
// panel did not, and drops the ones already given back.
func (conn *ftpConn) track(session *ftpclient.Client) bool {
	conn.mu.Lock()
	if conn.ctx.Err() != nil {
		conn.mu.Unlock()
		return false
	}
	kept := conn.sessions[:0]
	for _, held := range conn.sessions {
		if held != session && !held.Done() {
			kept = append(kept, held)
		}
	}
	conn.sessions = append(kept, session)
	conn.mu.Unlock()
	return true
}

// Status is the connection page's view of the login.
func (conn *ftpConn) Status() sshconn.Status {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	return conn.status
}

// TrustHostKey and RejectHostKey answer the FTPS certificate question.
func (conn *ftpConn) TrustHostKey(save bool) {
	conn.mu.Lock()
	asking := conn.certAsking
	answers := conn.certAnswers
	conn.mu.Unlock()
	if !asking || answers == nil {
		return
	}
	select {
	case answers <- certReply{accept: true, save: save}:
	default:
	}
}

func (conn *ftpConn) RejectHostKey() {
	conn.mu.Lock()
	asking := conn.certAsking
	answers := conn.certAnswers
	conn.mu.Unlock()
	if !asking || answers == nil {
		return
	}
	select {
	case answers <- certReply{}:
	default:
	}
}

// SubmitKeyPassphrase and SkipIdentity answer questions an FTP connection never asks.
func (conn *ftpConn) SubmitKeyPassphrase(string) {}
func (conn *ftpConn) SkipIdentity()              {}

func (conn *ftpConn) SubmitPassword(password string) { conn.SubmitAnswers([]string{password}) }

func (conn *ftpConn) SubmitAnswers(answers []string) {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	if conn.status.Phase != sshconn.PhasePasswordPrompt || conn.ctx.Err() != nil {
		return
	}
	conn.status.Phase = sshconn.PhaseConnecting
	conn.status.Version++
	conn.answers <- answers
}

// Cancel stops the login and gives up every session the panel still holds.
func (conn *ftpConn) Cancel() {
	conn.cancel()
	conn.mu.Lock()
	sessions := conn.sessions
	conn.sessions = nil
	conn.initial = nil
	conn.password = ""
	conn.certAsking, conn.certAnswers = false, nil
	conn.status.Version++
	conn.status.Phase = sshconn.PhaseClosed
	conn.mu.Unlock()
	for _, session := range sessions {
		_ = session.Close()
	}
	if conn.notify != nil {
		conn.notify()
	}
}

// OpenShell has nothing to start: an FTP server offers no shell.
func (conn *ftpConn) OpenShell(sshconn.ShellConfig) (Shell, error) { return nil, errFTPTerminal }

// The capabilities only an SSH server has, said the way a Telnet session says
// them, so a menu item that reaches an FTP host fails with words instead of a
// panic.
func (conn *ftpConn) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, errNoServer
}

func (conn *ftpConn) DialShellContext(context.Context, string, string) (net.Conn, error) {
	return nil, errNoServer
}

func (conn *ftpConn) Listen(string, string) (net.Listener, error) { return nil, errNoServer }

func (conn *ftpConn) ListenContext(context.Context, string, string, func(net.Listener) error) (net.Listener, error) {
	return nil, errNoServer
}

func (conn *ftpConn) RunCommand(context.Context, string, int) ([]byte, error) {
	return nil, errNoServer
}

func (conn *ftpConn) Exec(context.Context, string, int) (sshconn.ExecResult, error) {
	return sshconn.ExecResult{}, errNoServer
}

func (conn *ftpConn) StreamCommand(context.Context, string, int, func([]byte) bool) error {
	return errNoServer
}
