package tls_test

import (
	"crypto/sha256"
	gotls "crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"reflect"
	"testing"
	"time"

	"github.com/exclavenetwork/exclave-core/v5/common"
	"github.com/exclavenetwork/exclave-core/v5/common/protocol/tls/cert"
	. "github.com/exclavenetwork/exclave-core/v5/transport/internet/tls"
)

func TestCertificateIssuing(t *testing.T) {
	certificate := ParseCertificate(cert.MustGenerate(nil, cert.Authority(true), cert.KeyUsage(x509.KeyUsageCertSign)))
	certificate.Usage = Certificate_AUTHORITY_ISSUE

	c := &Config{
		Certificate: []*Certificate{
			certificate,
		},
	}

	tlsConfig := c.GetTLSConfig()
	v2rayCert, err := tlsConfig.GetCertificate(&gotls.ClientHelloInfo{
		ServerName: "www.v2fly.org",
	})
	common.Must(err)

	x509Cert, err := x509.ParseCertificate(v2rayCert.Certificate[0])
	common.Must(err)
	if !x509Cert.NotAfter.After(time.Now()) {
		t.Error("NotAfter: ", x509Cert.NotAfter)
	}
}

func TestExpiredCertificate(t *testing.T) {
	caCert := cert.MustGenerate(nil, cert.Authority(true), cert.KeyUsage(x509.KeyUsageCertSign))
	expiredCert := cert.MustGenerate(caCert, cert.NotAfter(time.Now().Add(time.Minute*-2)), cert.CommonName("www.v2fly.org"), cert.DNSNames("www.v2fly.org"))

	certificate := ParseCertificate(caCert)
	certificate.Usage = Certificate_AUTHORITY_ISSUE

	certificate2 := ParseCertificate(expiredCert)

	c := &Config{
		Certificate: []*Certificate{
			certificate,
			certificate2,
		},
	}

	tlsConfig := c.GetTLSConfig()
	v2rayCert, err := tlsConfig.GetCertificate(&gotls.ClientHelloInfo{
		ServerName: "www.v2fly.org",
	})
	common.Must(err)

	x509Cert, err := x509.ParseCertificate(v2rayCert.Certificate[0])
	common.Must(err)
	if !x509Cert.NotAfter.After(time.Now()) {
		t.Error("NotAfter: ", x509Cert.NotAfter)
	}
}

func TestInsecureCertificates(t *testing.T) {
	c := &Config{}

	tlsConfig := c.GetTLSConfig()
	if len(tlsConfig.CipherSuites) > 0 {
		t.Fatal("Unexpected tls cipher suites list: ", tlsConfig.CipherSuites)
	}
}

func BenchmarkCertificateIssuing(b *testing.B) {
	certificate := ParseCertificate(cert.MustGenerate(nil, cert.Authority(true), cert.KeyUsage(x509.KeyUsageCertSign)))
	certificate.Usage = Certificate_AUTHORITY_ISSUE

	c := &Config{
		Certificate: []*Certificate{
			certificate,
		},
	}

	tlsConfig := c.GetTLSConfig()
	lenCerts := len(tlsConfig.Certificates)

	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		_, _ = tlsConfig.GetCertificate(&gotls.ClientHelloInfo{
			ServerName: "www.v2fly.org",
		})
		delete(tlsConfig.NameToCertificate, "www.v2fly.org")
		tlsConfig.Certificates = tlsConfig.Certificates[:lenCerts]
	}
}

func TestClone(t *testing.T) {
	config1 := &Config{
		AllowInsecure: true,
		Certificate: []*Certificate{
			{
				Certificate: []byte{1},
				Key:         []byte{1},
			},
		},
		ServerName:                           "1",
		NextProtocol:                         []string{"1"},
		DisableSystemRoot:                    true,
		PinnedPeerCertificateChainSha256:     [][]byte{{1}},
		VerifyClientCertificate:              true,
		MinVersion:                           Config_TLS1_0,
		MaxVersion:                           Config_TLS1_0,
		AllowInsecureIfPinnedPeerCertificate: true,
		Ciphersuites:                         []uint32{1},
		PinnedPeerCertificatePublicKeySha256: [][]byte{{1}},
		PinnedPeerCertificateSha256:          [][]byte{{1}},
		ServerNameToVerify:                   []string{"1"},
		EnableSessionResumption:              true,
		CurvePreferences:                     []uint32{uint32(gotls.SecP384r1MLKEM1024)},
		Ech: &Config_ECH{
			Enabled:     true,
			Config:      []byte{1},
			QueryDomain: "1",
			Key:         []byte{1},
		},
	}
	for i := 0; i < reflect.ValueOf(config1).Elem().Type().NumField(); i++ {
		field := reflect.ValueOf(config1).Elem().Type().Field(i)
		switch name := field.Name; name {
		case "AllowInsecure", "Certificate", "ServerName", "NextProtocol", "DisableSystemRoot",
			"PinnedPeerCertificateChainSha256", "VerifyClientCertificate", "MinVersion",
			"MaxVersion", "AllowInsecureIfPinnedPeerCertificate", "Ciphersuites",
			"PinnedPeerCertificatePublicKeySha256", "PinnedPeerCertificateSha256",
			"ServerNameToVerify", "EnableSessionResumption", "CurvePreferences", "Ech":
		default:
			if !field.IsExported() {
				continue
			}
			t.Errorf("unknown field %q", name)
		}
	}
	config2 := config1.Clone()
	if !reflect.DeepEqual(config1, config2) {
		t.Errorf("failed to copy a field")
	}
	for i := 0; i < reflect.ValueOf(config1.Ech).Elem().Type().NumField(); i++ {
		field := reflect.ValueOf(config1.Ech).Elem().Type().Field(i)
		switch name := field.Name; name {
		case "Enabled", "Config", "QueryDomain", "Key":
		default:
			if !field.IsExported() {
				continue
			}
			t.Errorf("unknown field %q", name)
		}
	}
	if !reflect.DeepEqual(config1.Ech, config2.Ech) {
		t.Errorf("failed to copy a field")
	}
}

func TestParseCurveID(t *testing.T) {
	cases := []struct {
		in   string
		want gotls.CurveID
	}{
		{"SecP384r1MLKEM1024", gotls.SecP384r1MLKEM1024},
		{"secp384r1mlkem1024", gotls.SecP384r1MLKEM1024},
		{"P384MLKEM1024", gotls.SecP384r1MLKEM1024},
		{"SecP256r1MLKEM768", gotls.SecP256r1MLKEM768},
		{"X25519MLKEM768", gotls.X25519MLKEM768},
		{"MLKEM1024", gotls.MLKEM1024},
		{"X25519", gotls.X25519},
		{"P384", gotls.CurveP384},
		{"P-384", gotls.CurveP384},
		{"CurveP384", gotls.CurveP384},
		{"secp384r1", gotls.CurveP384},
		{"P521", gotls.CurveP521},
		{"P256", gotls.CurveP256},
	}
	for _, tc := range cases {
		got, err := ParseCurveID(tc.in)
		if err != nil {
			t.Fatalf("ParseCurveID(%q) unexpected error: %v", tc.in, err)
		}
		if got != tc.want {
			t.Errorf("ParseCurveID(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
	if _, err := ParseCurveID("NotACurve"); err == nil {
		t.Errorf("ParseCurveID(NotACurve) expected error, got nil")
	}
}

// recordingConn wraps a net.Conn and counts server-to-client TLS record writes
// and observes whether a TLS 1.3 HelloRetryRequest (special random value) appears.
type hrrDetectorConn struct {
	net.Conn
	sawHRR bool
}

var tls13HRRRandom = []byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
	0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
	0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

func (c *hrrDetectorConn) Write(p []byte) (int, error) {
	// Check for the RFC 8446 Section 4.1.3 HelloRetryRequest sentinel random.
	for i := 0; i+len(tls13HRRRandom) <= len(p); i++ {
		if string(p[i:i+len(tls13HRRRandom)]) == string(tls13HRRRandom) {
			c.sawHRR = true
			break
		}
	}
	return c.Conn.Write(p)
}

func TestSessionResumptionAndCurvePreferences(t *testing.T) {
	caCert := cert.MustGenerate(nil, cert.Authority(true), cert.KeyUsage(x509.KeyUsageCertSign))
	serverLeaf := cert.MustGenerate(caCert, cert.CommonName("example.test"), cert.DNSNames("example.test"))

	serverCertPEM, serverKeyPEM := serverLeaf.ToPEM()
	serverKeyPair, err := gotls.X509KeyPair(serverCertPEM, serverKeyPEM)
	common.Must(err)
	caPEM, _ := caCert.ToPEM()

	parsedLeaf, err := x509.ParseCertificate(serverKeyPair.Certificate[0])
	common.Must(err)
	leafSPKIHash := sha256.Sum256(parsedLeaf.RawSubjectPublicKeyInfo)

	serverTLSConfig := &gotls.Config{
		Certificates:     []gotls.Certificate{serverKeyPair},
		MinVersion:       gotls.VersionTLS13,
		CurvePreferences: []gotls.CurveID{gotls.SecP384r1MLKEM1024},
		NextProtos:       []string{"h2", "http/1.1"},
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	common.Must(err)
	defer ln.Close()

	hrrCh := make(chan bool, 10)
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func(raw net.Conn) {
				det := &hrrDetectorConn{Conn: raw}
				sconn := gotls.Server(det, serverTLSConfig)
				defer sconn.Close()
				if err := sconn.Handshake(); err != nil {
					hrrCh <- det.sawHRR
					return
				}
				hrrCh <- det.sawHRR
				_, _ = sconn.Write([]byte("ok"))
				_, _ = io.Copy(io.Discard, sconn)
			}(raw)
		}
	}()

	dialOnce := func(cfg *Config) (gotls.ConnectionState, bool) {
		t.Helper()
		raw, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer raw.Close()
		tc := cfg.GetTLSConfig()
		c := gotls.Client(raw, tc)
		if err := c.Handshake(); err != nil {
			t.Fatalf("handshake: %v", err)
		}
		// Read response so TLS 1.3 NewSessionTicket is consumed and cached.
		buf := make([]byte, 2)
		if _, err := io.ReadFull(c, buf); err != nil {
			t.Fatalf("read: %v", err)
		}
		state := c.ConnectionState()
		_ = c.Close()
		return state, <-hrrCh
	}

	// Default config without curvePreferences triggers HRR and does not resume.
	defaultCfg := &Config{
		ServerName:        "example.test",
		DisableSystemRoot: true,
		Certificate: []*Certificate{{
			Certificate: caPEM,
			Usage:       Certificate_AUTHORITY_VERIFY,
		}},
	}
	if defaultCfg.GetTLSConfig().ClientSessionCache != nil {
		t.Fatalf("expected nil ClientSessionCache when EnableSessionResumption is false")
	}
	st0, sawHRR0 := dialOnce(defaultCfg)
	if !sawHRR0 {
		t.Fatalf("expected HelloRetryRequest without curvePreferences")
	}
	if st0.DidResume {
		t.Fatalf("unexpected resumption on first handshake")
	}
	st0b, _ := dialOnce(defaultCfg)
	if st0b.DidResume {
		t.Fatalf("unexpected resumption when EnableSessionResumption is false")
	}

	// Enabled resumption + SecP384r1MLKEM1024 + SPKI pin: no HRR, second handshake resumes.
	cfg1 := &Config{
		ServerName:                           "example.test",
		DisableSystemRoot:                    true,
		EnableSessionResumption:              true,
		CurvePreferences:                     []uint32{uint32(gotls.SecP384r1MLKEM1024)},
		PinnedPeerCertificatePublicKeySha256: [][]byte{leafSPKIHash[:]},
		Certificate: []*Certificate{{
			Certificate: caPEM,
			Usage:       Certificate_AUTHORITY_VERIFY,
		}},
	}
	st1, sawHRR1 := dialOnce(cfg1)
	if sawHRR1 {
		t.Fatalf("unexpected HelloRetryRequest when CurvePreferences=[SecP384r1MLKEM1024]")
	}
	if st1.CurveID != gotls.SecP384r1MLKEM1024 {
		t.Fatalf("CurveID = %v, want SecP384r1MLKEM1024", st1.CurveID)
	}
	if st1.DidResume {
		t.Fatalf("first connection with cfg1 should not resume")
	}

	st2, sawHRR2 := dialOnce(cfg1)
	if sawHRR2 {
		t.Fatalf("unexpected HelloRetryRequest on resumed connection")
	}
	if !st2.DidResume {
		t.Fatalf("second connection with cfg1 did not resume")
	}
	if st2.CurveID != gotls.SecP384r1MLKEM1024 {
		t.Fatalf("resumed CurveID = %v, want SecP384r1MLKEM1024", st2.CurveID)
	}

	// Cloned / separate Config must NOT share cfg1's session cache.
	cfg2 := cfg1.Clone()
	st3, sawHRR3 := dialOnce(cfg2)
	if sawHRR3 {
		t.Fatalf("unexpected HelloRetryRequest on cfg2")
	}
	if st3.DidResume {
		t.Fatalf("distinct Config unexpectedly resumed cfg1's session")
	}
}
