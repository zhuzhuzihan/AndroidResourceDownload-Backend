package mailer

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// smtpServer is a minimal SMTP responder: enough of the protocol to prove the
// client can deliver over implicit TLS (465) and STARTTLS (587).
type smtpServer struct {
	ln            net.Listener
	serverTLS     *tls.Config
	implicit      bool
	offerSTARTTLS bool
	authFails     bool
	messages      chan string

	mu    sync.Mutex
	conns []net.Conn
}

func newSMTPServer(t *testing.T, serverTLS *tls.Config, implicit, offerSTARTTLS, authFails bool) *smtpServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	s := &smtpServer{
		ln:            ln,
		serverTLS:     serverTLS,
		implicit:      implicit,
		offerSTARTTLS: offerSTARTTLS,
		authFails:     authFails,
		messages:      make(chan string, 4),
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.conns = append(s.conns, conn)
			s.mu.Unlock()
			go s.handle(conn)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, c := range s.conns {
			_ = c.Close()
		}
	})
	return s
}

func (s *smtpServer) port() int {
	return s.ln.Addr().(*net.TCPAddr).Port
}

func (s *smtpServer) handle(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	if s.implicit {
		tlsConn := tls.Server(conn, s.serverTLS)
		if err := tlsConn.Handshake(); err != nil {
			return
		}
		conn = tlsConn
	}
	r := bufio.NewReader(conn)
	w := bufio.NewWriter(conn)
	write := func(line string) bool {
		if _, err := w.WriteString(line + "\r\n"); err != nil {
			return false
		}
		return w.Flush() == nil
	}
	if !write("220 test ESMTP") {
		return
	}

	tlsActive := s.implicit
	inData := false
	var data strings.Builder
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		if inData {
			if line == "." {
				inData = false
				select {
				case s.messages <- data.String():
				default:
				}
				data.Reset()
				if !write("250 OK") {
					return
				}
				continue
			}
			data.WriteString(line)
			data.WriteString("\n")
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		switch strings.ToUpper(fields[0]) {
		case "EHLO", "HELO":
			resp := "250-test"
			if s.offerSTARTTLS && !tlsActive {
				resp += "\r\n250-STARTTLS"
			}
			resp += "\r\n250 AUTH PLAIN"
			if _, err := w.WriteString(resp + "\r\n"); err != nil {
				return
			}
			if w.Flush() != nil {
				return
			}
		case "STARTTLS":
			if !s.offerSTARTTLS || tlsActive {
				if !write("502 not implemented") {
					return
				}
				continue
			}
			if !write("220 Ready to start TLS") {
				return
			}
			tlsConn := tls.Server(conn, s.serverTLS)
			if err := tlsConn.Handshake(); err != nil {
				return
			}
			conn = tlsConn
			r = bufio.NewReader(conn)
			w = bufio.NewWriter(conn)
			tlsActive = true
		case "AUTH":
			if s.authFails {
				if !write("535 5.7.8 Authentication failed") {
					return
				}
				continue
			}
			if !write("235 2.7.0 OK") {
				return
			}
		case "MAIL", "RCPT":
			if !write("250 OK") {
				return
			}
		case "DATA":
			inData = true
			if !write("354 End data with <CR><LF>.<CR><LF>") {
				return
			}
		case "QUIT":
			write("221 Bye")
			return
		default:
			if !write("250 OK") {
				return
			}
		}
	}
}

// testTLS returns a self-signed server config and a client config that trusts it.
func testTLS(t *testing.T) (*tls.Config, *tls.Config) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	serverTLS := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	}
	clientTLS := &tls.Config{RootCAs: pool, ServerName: "127.0.0.1"}
	return serverTLS, clientTLS
}

func TestResolveTLSMode(t *testing.T) {
	assert.Equal(t, TLSImplicit, ResolveTLSMode("", 465))
	assert.Equal(t, TLSStartTLS, ResolveTLSMode("", 587))
	assert.Equal(t, TLSNone, ResolveTLSMode("", 25))
	assert.Equal(t, TLSImplicit, ResolveTLSMode("implicit", 587))
	assert.Equal(t, TLSStartTLS, ResolveTLSMode("StartTLS", 465))
	assert.Equal(t, TLSNone, ResolveTLSMode("none", 465))
}

func TestSendRejectsHeaderInjection(t *testing.T) {
	m := NewSMTP(SMTPConfig{Host: "127.0.0.1", Port: 25, From: "no-reply@example.com"})
	err := m.Send(context.Background(), "victim@example.com\r\nBcc: attacker@example.com", "subject", "body")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "line breaks")
}

func TestSendRequiresFromAddress(t *testing.T) {
	m := NewSMTP(SMTPConfig{Host: "127.0.0.1", Port: 25})
	require.Error(t, m.Send(context.Background(), "user@example.com", "subject", "body"))
}

func TestSendOverImplicitTLS(t *testing.T) {
	serverTLS, clientTLS := testTLS(t)
	srv := newSMTPServer(t, serverTLS, true, false, false)
	m := NewSMTP(SMTPConfig{
		Host:          "127.0.0.1",
		Port:          srv.port(),
		Username:      "user",
		Password:      "pass",
		From:          "no-reply@example.com",
		TLS:           "implicit",
		TLSConfig:     clientTLS,
		Timeout:       5 * time.Second,
		MaxConcurrent: 2,
	})
	require.NoError(t, m.Send(context.Background(), "user@example.com", "WebDAVBox login code", "code 123456"))
	select {
	case msg := <-srv.messages:
		assert.Contains(t, msg, "code 123456")
		assert.Contains(t, msg, "To: user@example.com")
	case <-time.After(5 * time.Second):
		t.Fatal("no message delivered over implicit TLS")
	}
}

func TestSendOverSTARTTLS(t *testing.T) {
	serverTLS, clientTLS := testTLS(t)
	srv := newSMTPServer(t, serverTLS, false, true, false)
	m := NewSMTP(SMTPConfig{
		Host:          "127.0.0.1",
		Port:          srv.port(),
		Username:      "user",
		Password:      "pass",
		From:          "no-reply@example.com",
		TLS:           "starttls",
		TLSConfig:     clientTLS,
		Timeout:       5 * time.Second,
		MaxConcurrent: 2,
	})
	require.NoError(t, m.Send(context.Background(), "user@example.com", "WebDAVBox login code", "code 654321"))
	select {
	case msg := <-srv.messages:
		assert.Contains(t, msg, "code 654321")
	case <-time.After(5 * time.Second):
		t.Fatal("no message delivered over STARTTLS")
	}
}

func TestSendSurfacesAuthFailure(t *testing.T) {
	serverTLS, clientTLS := testTLS(t)
	srv := newSMTPServer(t, serverTLS, true, false, true)
	m := NewSMTP(SMTPConfig{
		Host:      "127.0.0.1",
		Port:      srv.port(),
		Username:  "user",
		Password:  "wrong",
		From:      "no-reply@example.com",
		TLS:       "implicit",
		TLSConfig: clientTLS,
		Timeout:   5 * time.Second,
	})
	err := m.Send(context.Background(), "user@example.com", "subject", "body")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "auth")
}

func TestSendRequiresSTARTTLSSupport(t *testing.T) {
	serverTLS, clientTLS := testTLS(t)
	srv := newSMTPServer(t, serverTLS, false, false, false)
	m := NewSMTP(SMTPConfig{
		Host:      "127.0.0.1",
		Port:      srv.port(),
		From:      "no-reply@example.com",
		TLS:       "starttls",
		TLSConfig: clientTLS,
		Timeout:   5 * time.Second,
	})
	err := m.Send(context.Background(), "user@example.com", "subject", "body")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "STARTTLS")
}
