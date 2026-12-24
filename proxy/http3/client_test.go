package http3

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	stdnet "net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
	"google.golang.org/protobuf/types/known/anypb"

	core "github.com/exclavenetwork/exclave-core/v5"
	"github.com/exclavenetwork/exclave-core/v5/app/proxyman"
	_ "github.com/exclavenetwork/exclave-core/v5/app/proxyman/outbound"
	"github.com/exclavenetwork/exclave-core/v5/common"
	"github.com/exclavenetwork/exclave-core/v5/common/net"
	"github.com/exclavenetwork/exclave-core/v5/common/protocol/tls/cert"
	"github.com/exclavenetwork/exclave-core/v5/common/serial"
	"github.com/exclavenetwork/exclave-core/v5/features/outbound"
	"github.com/exclavenetwork/exclave-core/v5/proxy"
	"github.com/exclavenetwork/exclave-core/v5/transport/internet"
	v2tls "github.com/exclavenetwork/exclave-core/v5/transport/internet/tls"
)

func TestHTTP3ClientConnIsStale(t *testing.T) {
	now := time.Now().UnixNano()
	lastRecv := &atomic.Int64{}
	lastRecv.Store(now)

	// Fresh connection is not stale.
	if elapsed := now - lastRecv.Load(); elapsed >= int64(maxWallClockIdle) {
		t.Fatalf("fresh timestamp marked stale")
	}

	// Simulate phone sleep: wall clock advances 26s without receiving packets.
	future := now + int64(26*time.Second)
	if elapsed := future - lastRecv.Load(); elapsed < int64(maxWallClockIdle) {
		t.Fatalf("26s idle not detected as stale")
	}

	// Backward NTP jump does not spuriously mark as stale.
	past := now - int64(60*time.Second)
	if elapsed := past - lastRecv.Load(); elapsed >= int64(maxWallClockIdle) {
		t.Fatalf("backward clock jump spuriously marked stale")
	}
}

func TestQUICPacketConnTracksLastRecvWithoutCounters(t *testing.T) {
	ln, err := stdnet.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	pc, err := stdnet.ListenUDP("udp", &stdnet.UDPAddr{IP: stdnet.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	c := &internet.PacketConnWrapper{Conn: pc, Dest: ln.LocalAddr()}
	defer c.Close()

	pconn, lastRecv := newQUICPacketConn(c)
	defer pconn.Close()

	old := time.Now().Add(-time.Minute).UnixNano()
	lastRecv.Store(old)

	// Send from client to listener and echo back.
	if _, err := pconn.WriteTo([]byte("ping"), ln.LocalAddr()); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	buf := make([]byte, 64)
	n, from, err := ln.ReadFrom(buf)
	if err != nil {
		t.Fatalf("server ReadFrom: %v", err)
	}
	if _, err := ln.WriteTo(buf[:n], from); err != nil {
		t.Fatalf("server WriteTo: %v", err)
	}
	if _, _, err := pconn.ReadFrom(buf); err != nil {
		t.Fatalf("client ReadFrom: %v", err)
	}
	if lastRecv.Load() <= old {
		t.Fatalf("lastRecv was not updated on ReadFrom")
	}
}

type fakeDialer struct {
	mu      sync.Mutex
	dials   int
	delay   time.Duration
	address net.Destination
}

func (d *fakeDialer) Dial(ctx context.Context, dest net.Destination) (internet.Connection, error) {
	d.mu.Lock()
	delay := d.delay
	d.dials++
	d.mu.Unlock()
	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	pc, err := stdnet.ListenUDP("udp", &stdnet.UDPAddr{IP: stdnet.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		return nil, err
	}
	raddr, err := stdnet.ResolveUDPAddr("udp", dest.NetAddr())
	if err != nil {
		pc.Close()
		return nil, err
	}
	return &internet.PacketConnWrapper{Conn: pc, Dest: raddr}, nil
}

func (d *fakeDialer) Address() net.Address { return nil }

func TestHTTP3GetOrDialConnResilience(t *testing.T) {
	caCert := cert.MustGenerate(nil, cert.Authority(true), cert.KeyUsage(x509.KeyUsageCertSign))
	serverLeaf := cert.MustGenerate(caCert, cert.CommonName("h3.test"), cert.DNSNames("h3.test"))
	serverCertPEM, serverKeyPEM := serverLeaf.ToPEM()
	serverKeyPair, err := tls.X509KeyPair(serverCertPEM, serverKeyPEM)
	common.Must(err)
	caPEM, _ := caCert.ToPEM()

	udpConn, err := stdnet.ListenUDP("udp", &stdnet.UDPAddr{IP: stdnet.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer udpConn.Close()

	h3Server := &http3.Server{
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{serverKeyPair},
			MinVersion:   tls.VersionTLS13,
			NextProtos:   []string{"h3"},
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Host == "reset.test:443" {
				// Force a single-stream error without closing the QUIC connection.
				if hj, ok := w.(http3.HTTPStreamer); ok {
					str := hj.HTTPStream()
					str.CancelWrite(0x100)
					str.CancelRead(0x100)
					return
				}
			}
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "ok")
		}),
	}
	go func() { _ = h3Server.Serve(udpConn) }()
	defer h3Server.Close()

	udpAddr := udpConn.LocalAddr().(*net.UDPAddr)
	dest := net.Destination{
		Address: net.IPAddress(udpAddr.IP),
		Port:    net.Port(udpAddr.Port),
		Network: net.Network_UDP,
	}

	tlsSettings := &v2tls.Config{
		ServerName:              "h3.test",
		DisableSystemRoot:       true,
		EnableSessionResumption: true,
		CurvePreferences:        []uint32{uint32(tls.SecP384r1MLKEM1024)},
		Certificate: []*v2tls.Certificate{{
			Certificate: caPEM,
			Usage:       v2tls.Certificate_AUTHORITY_VERIFY,
		}},
	}

	clientCtx, clientCancel := context.WithCancel(context.Background())
	client := &Client{
		serverAddress: dest,
		ctx:           clientCtx,
		cancel:        clientCancel,
	}
	defer client.Close()

	// 1. Cancelled first request must NOT abort the in-flight QUIC dial.
	dialer := &fakeDialer{delay: 150 * time.Millisecond, address: dest}
	shortCtx, shortCancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer shortCancel()
	if _, err := client.getOrDialConn(shortCtx, dialer, tlsSettings); err == nil {
		t.Fatalf("expected first short-timeout request to fail with deadline exceeded")
	}

	// Second request reuses the in-flight / completed QUIC connection (still only 1 dial!).
	conn1, err := client.getOrDialConn(context.Background(), dialer, tlsSettings)
	if err != nil {
		t.Fatalf("second getOrDialConn failed: %v", err)
	}
	dialer.mu.Lock()
	if dialer.dials != 1 {
		t.Fatalf("expected 1 dial after cancelled first request, got %d", dialer.dials)
	}
	dialer.mu.Unlock()

	select {
	case <-conn1.ReceivedSettings():
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for HTTP/3 settings")
	}

	// 2. A single-stream reset must NOT close the shared QUIC connection.
	str1, err := conn1.OpenRequestStream(context.Background())
	if err != nil {
		t.Fatalf("OpenRequestStream: %v", err)
	}
	req1, _ := http.NewRequest(http.MethodConnect, "https://reset.test:443", nil)
	req1.Host = "reset.test:443"
	if err := str1.SendRequestHeader(req1); err != nil {
		t.Fatalf("SendRequestHeader: %v", err)
	}
	resp, err := str1.ReadResponse()
	if err == nil {
		resp.Body.Close()
		t.Fatalf("expected stream reset error")
	}
	client.closeIfConnDead(conn1)
	if client.cachedConn.Load() != conn1 {
		t.Fatalf("single stream error unexpectedly closed shared QUIC connection")
	}
	if conn1.Context().Err() != nil {
		t.Fatalf("shared QUIC connection context died after single stream error: %v", conn1.Context().Err())
	}

	// 3. Backdating wall-clock lastRecv beyond maxWallClockIdle triggers redial.
	dialer.mu.Lock()
	dialer.delay = 0
	dialer.mu.Unlock()
	conn1.lastRecv.Store(time.Now().Add(-26 * time.Second).UnixNano())
	conn2, err := client.getOrDialConn(context.Background(), dialer, tlsSettings)
	if err != nil {
		t.Fatalf("redial after stale wall-clock failed: %v", err)
	}
	if conn2 == conn1 {
		t.Fatalf("expected a new QUIC connection after wall-clock staleness")
	}
	dialer.mu.Lock()
	if dialer.dials != 2 {
		t.Fatalf("expected 2 dials after stale redial, got %d", dialer.dials)
	}
	dialer.mu.Unlock()
}

// A connect-udp tunnel must keep receiving datagrams after setupHTTPTunnel has returned.
func TestHTTP3UDPTunnelReceivesDatagrams(t *testing.T) {
	caCert := cert.MustGenerate(nil, cert.Authority(true), cert.KeyUsage(x509.KeyUsageCertSign))
	serverLeaf := cert.MustGenerate(caCert, cert.CommonName("h3.test"), cert.DNSNames("h3.test"))
	serverKeyPair, err := tls.X509KeyPair(serverLeaf.ToPEM())
	common.Must(err)
	caPEM, _ := caCert.ToPEM()

	udpConn, err := stdnet.ListenUDP("udp", &stdnet.UDPAddr{IP: stdnet.IPv4(127, 0, 0, 1), Port: 0})
	common.Must(err)
	defer udpConn.Close()
	h3Server := &http3.Server{
		EnableDatagrams: true,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{serverKeyPair},
			MinVersion:   tls.VersionTLS13,
			NextProtos:   []string{"h3"},
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			stream := w.(http3.HTTPStreamer).HTTPStream()
			for {
				datagram, err := stream.ReceiveDatagram(r.Context())
				if err != nil {
					return
				}
				if err := stream.SendDatagram(datagram); err != nil {
					return
				}
			}
		}),
	}
	go func() { _ = h3Server.Serve(udpConn) }()
	defer h3Server.Close()

	udpAddr := udpConn.LocalAddr().(*net.UDPAddr)
	config := &ClientConfig{
		Address:    net.NewIPOrDomain(net.IPAddress(udpAddr.IP)),
		Port:       uint32(udpAddr.Port),
		ConnectUdp: true,
	}
	tlsConfig := &v2tls.Config{
		ServerName:        "h3.test",
		DisableSystemRoot: true,
		Certificate: []*v2tls.Certificate{{
			Certificate: caPEM,
			Usage:       v2tls.Certificate_AUTHORITY_VERIFY,
		}},
	}
	instance, err := core.New(&core.Config{
		App: []*anypb.Any{serial.ToTypedMessage(&proxyman.OutboundConfig{})},
		Outbound: []*core.OutboundHandlerConfig{{
			Tag: "h3",
			SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{
				StreamSettings: &internet.StreamConfig{
					SecurityType:     serial.GetMessageType(tlsConfig),
					SecuritySettings: []*anypb.Any{serial.ToTypedMessage(tlsConfig)},
				},
			}),
			ProxySettings: serial.ToTypedMessage(config),
		}},
	})
	if err != nil {
		t.Fatalf("core.New: %v", err)
	}
	defer instance.Close()
	handler := instance.GetFeature(outbound.ManagerType()).(outbound.Manager).GetHandler("h3")
	client := handler.(interface{ GetOutbound() proxy.Outbound }).GetOutbound().(*Client)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	target := net.UDPDestination(net.ParseAddress("192.0.2.1"), 53)
	conn, err := client.setupHTTPTunnel(ctx, target, handler.(internet.Dialer), []byte("first"))
	if err != nil {
		t.Fatalf("setupHTTPTunnel: %v", err)
	}
	defer conn.Close()
	packetConn, ok := conn.(*http3PacketConn)
	if !ok {
		t.Fatalf("got a %T, want a datagram tunnel", conn)
	}
	b, skipped, err := readDatagram(packetConn)
	if err != nil {
		t.Fatalf("readDatagram: %v", err)
	}
	defer b.Release()
	if skipped || string(b.Bytes()) != "first" {
		t.Fatalf("got %q (skipped: %v), want the echoed first payload", b.Bytes(), skipped)
	}
}
