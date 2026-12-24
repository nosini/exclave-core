package http3

import (
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	uritemplate "github.com/yosida95/uritemplate/v3"

	core "github.com/exclavenetwork/exclave-core/v5"
	"github.com/exclavenetwork/exclave-core/v5/app/proxyman/outbound"
	"github.com/exclavenetwork/exclave-core/v5/common"
	"github.com/exclavenetwork/exclave-core/v5/common/buf"
	"github.com/exclavenetwork/exclave-core/v5/common/bytespool"
	"github.com/exclavenetwork/exclave-core/v5/common/net"
	"github.com/exclavenetwork/exclave-core/v5/common/session"
	"github.com/exclavenetwork/exclave-core/v5/common/signal"
	"github.com/exclavenetwork/exclave-core/v5/common/task"
	"github.com/exclavenetwork/exclave-core/v5/features/policy"
	"github.com/exclavenetwork/exclave-core/v5/proxy"
	"github.com/exclavenetwork/exclave-core/v5/transport"
	"github.com/exclavenetwork/exclave-core/v5/transport/internet"
	v2tls "github.com/exclavenetwork/exclave-core/v5/transport/internet/tls"
)

var (
	_ proxy.Outbound                    = (*Client)(nil)
	_ proxy.ClosableOutbound            = (*Client)(nil)
	_ proxy.OutboundWithInterfaceUpdate = (*Client)(nil)
)

type http3DialAttempt struct {
	done chan struct{}
	conn *http3ClientConn
	err  error
}

type Client struct {
	serverAddress net.Destination
	config        *ClientConfig
	policyManager policy.Manager
	transportLock sync.Mutex
	transport     *http3.Transport
	cachedConn    atomic.Pointer[http3ClientConn]
	createLock    sync.Mutex
	dialing       *http3DialAttempt
	connectUDP    bool
	uriTemplate   *uritemplate.Template
	ctxLock       sync.Mutex
	ctx           context.Context
	cancel        context.CancelFunc
}

func (c *Client) InterfaceUpdate() {
	_ = c.Close()
}

func (c *Client) Close() error {
	c.ctxLock.Lock()
	c.cancel()
	c.ctx, c.cancel = context.WithCancel(context.Background())
	c.ctxLock.Unlock()
	c.createLock.Lock()
	cachedConn := c.cachedConn.Swap(nil)
	c.transportLock.Lock()
	transport := c.transport
	c.transport = nil
	c.transportLock.Unlock()
	c.createLock.Unlock()
	if cachedConn != nil {
		cachedConn.close()
	}
	if transport != nil {
		transport.Close()
	}
	return nil
}

const (
	// maxWallClockIdle is the maximum wall-clock interval without a received packet
	// before a cached QUIC connection is treated as stale and redialed.
	// Go's monotonic clock pauses during Android suspend, so quic-go's idle timer
	// does not notice when the server has already dropped the connection after 30s.
	maxWallClockIdle = 25 * time.Second
	dialTimeout      = 10 * time.Second
)

type http3ClientConn struct {
	*http3.ClientConn
	rawConn   net.Conn
	lastRecv  *atomic.Int64
	closeOnce sync.Once
}

func (c *http3ClientConn) close() {
	c.closeOnce.Do(func() {
		c.CloseWithError(0, "")
		c.rawConn.Close()
	})
}

func (c *http3ClientConn) isStale(nowUnixNano int64) bool {
	select {
	case <-c.Context().Done():
		return true
	default:
	}
	if c.lastRecv != nil {
		if elapsed := nowUnixNano - c.lastRecv.Load(); elapsed >= int64(maxWallClockIdle) {
			return true
		}
	}
	return false
}

func (c *Client) closeCachedConn(conn *http3ClientConn) {
	if c.cachedConn.CompareAndSwap(conn, nil) {
		conn.close()
	}
}

func (c *Client) closeIfConnDead(conn *http3ClientConn) {
	if conn.Context().Err() != nil {
		c.closeCachedConn(conn)
	}
}

func NewClient(ctx context.Context, config *ClientConfig) (*Client, error) {
	serverAddress := net.Destination{
		Address: config.Address.AsAddress(),
		Port:    net.Port(config.Port),
		Network: net.Network_UDP,
	}
	v := core.MustFromContext(ctx)
	client := &Client{
		serverAddress: serverAddress,
		config:        config,
		policyManager: v.GetFeature(policy.ManagerType()).(policy.Manager),
		connectUDP:    config.ConnectUdp,
	}
	if config.ConnectUdp {
		var err error
		if len(config.UriTemplate) == 0 {
			client.uriTemplate, err = uritemplate.New((&url.URL{
				Scheme: "https",
				Host:   serverAddress.NetAddr(),
			}).String() + "/.well-known/masque/udp/{target_host}/{target_port}/")
		} else {
			client.uriTemplate, err = uritemplate.New(config.UriTemplate)
		}
		if err != nil {
			return nil, err
		}
	}
	client.ctx, client.cancel = context.WithCancel(context.Background())
	return client, nil
}

func (c *Client) Process(ctx context.Context, link *transport.Link, dialer internet.Dialer) error {
	outbound := session.OutboundFromContext(ctx)
	if outbound == nil || !outbound.Target.IsValid() {
		return newError("target not specified.")
	}
	target := outbound.Target

	if target.Network == net.Network_UDP && !c.connectUDP {
		return newError("UDP is not supported by HTTP/3 outbound")
	}

	newError("tunneling request to ", target, " via ", c.serverAddress.NetAddr()).WriteToLog(session.ExportIDToError(ctx))

	var firstPayload []byte
	if reader, ok := link.Reader.(buf.TimeoutReader); ok {
		if mbuf, _ := reader.ReadMultiBufferTimeout(proxy.FirstPayloadTimeout); mbuf != nil {
			mlen := mbuf.Len()
			firstPayload = bytespool.Alloc(mlen)
			mbuf, _ = buf.SplitBytes(mbuf, firstPayload)
			firstPayload = firstPayload[:mlen]
			buf.ReleaseMulti(mbuf)
			defer bytespool.Free(firstPayload)
		}
	}

	conn, err := c.setupHTTPTunnel(ctx, target, dialer, firstPayload)
	if err != nil {
		return newError("failed to find an available destination").Base(err)
	}
	defer conn.Close()

	newError("tunneling request to ", target, " via ", c.serverAddress.NetAddr()).WriteToLog(session.ExportIDToError(ctx))

	p := c.policyManager.ForLevel(c.config.Level)

	ctx, cancel := context.WithCancel(ctx)
	timer := signal.CancelAfterInactivity(ctx, cancel, p.Timeouts.ConnectionIdle)

	var writer buf.Writer
	var reader buf.Reader
	if target.Network == net.Network_UDP {
		dialFunc := func(dest net.Destination, b []byte) (net.Conn, error) {
			conn, err := c.setupHTTPTunnel(ctx, dest, dialer, b)
			if err != nil {
				return nil, err
			}
			newError("tunneling request to ", dest, " via ", c.serverAddress.NetAddr()).WriteToLog(session.ExportIDToError(ctx))
			return conn, nil
		}
		udpIO := newUdpIO(conn, target, dialFunc)
		defer udpIO.close()
		writer = udpIO
		reader = udpIO
	} else {
		writer = buf.NewWriter(conn)
		reader = buf.NewReader(conn)
	}

	requestFunc := func() error {
		defer timer.SetTimeout(p.Timeouts.DownlinkOnly)
		return buf.Copy(link.Reader, writer, buf.UpdateActivity(timer))
	}
	responseFunc := func() error {
		defer timer.SetTimeout(p.Timeouts.UplinkOnly)
		return buf.Copy(reader, link.Writer, buf.UpdateActivity(timer))
	}

	responseDonePost := task.OnSuccess(responseFunc, task.Close(link.Writer))
	if err := task.Run(ctx, requestFunc, responseDonePost); err != nil {
		return newError("connection ends").Base(err)
	}

	return nil
}

func (c *Client) getOrDialConn(ctx context.Context, dialer internet.Dialer, tlsSettings *v2tls.Config) (*http3ClientConn, error) {
	c.createLock.Lock()
	clientConn := c.cachedConn.Load()
	if clientConn != nil {
		if !clientConn.isStale(time.Now().UnixNano()) {
			c.createLock.Unlock()
			return clientConn, nil
		}
		c.closeCachedConn(clientConn)
	}
	if attempt := c.dialing; attempt != nil {
		c.createLock.Unlock()
		select {
		case <-attempt.done:
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return attempt.conn, attempt.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}

	c.ctxLock.Lock()
	dialParentCtx := c.ctx
	c.ctxLock.Unlock()
	if dialParentCtx.Err() != nil {
		c.createLock.Unlock()
		return nil, dialParentCtx.Err()
	}

	attempt := &http3DialAttempt{done: make(chan struct{})}
	c.dialing = attempt
	c.createLock.Unlock()

	go func() {
		// Decouple connection establishment from the triggering request's cancellation
		// while preserving context values and cancelling on Client.Close/InterfaceUpdate.
		dialCtx, dialCancel := context.WithTimeout(context.WithoutCancel(ctx), dialTimeout)
		stopDial := context.AfterFunc(dialParentCtx, dialCancel)
		defer func() {
			stopDial()
			dialCancel()
		}()

		var newConn *http3ClientConn
		var dialErr error

		tlsCfg, err := tlsSettings.GetTLSConfigWithContext(dialCtx, v2tls.WithNextProto("h3"), v2tls.WithDestination(c.serverAddress))
		if err != nil {
			dialErr = err
		} else {
			rawConn, err := dialer.Dial(dialCtx, c.serverAddress)
			if err != nil {
				dialErr = err
			} else {
				packetConn, lastRecv := newQUICPacketConn(rawConn)
				quicConn, err := quic.Dial(dialCtx, packetConn, rawConn.RemoteAddr(), tlsCfg, &quic.Config{
					KeepAlivePeriod:      time.Second * 15,
					HandshakeIdleTimeout: time.Second * 8,
					EnableDatagrams:      c.connectUDP,
				})
				if err != nil {
					rawConn.Close()
					dialErr = err
				} else {
					c.transportLock.Lock()
					if c.transport == nil {
						c.transport = &http3.Transport{EnableDatagrams: c.connectUDP}
					}
					transport := c.transport
					c.transportLock.Unlock()
					newConn = &http3ClientConn{
						ClientConn: transport.NewClientConn(quicConn),
						rawConn:    rawConn,
						lastRecv:   lastRecv,
					}
				}
			}
		}

		c.createLock.Lock()
		if dialErr == nil && dialParentCtx.Err() != nil {
			newConn.close()
			newConn = nil
			dialErr = dialParentCtx.Err()
		}
		if dialErr == nil {
			c.cachedConn.Store(newConn)
			attempt.conn = newConn
		} else {
			attempt.err = dialErr
		}
		if c.dialing == attempt {
			c.dialing = nil
		}
		close(attempt.done)
		c.createLock.Unlock()
	}()

	select {
	case <-attempt.done:
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return attempt.conn, attempt.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// setupHTTPTunnel will create a socket tunnel via HTTP CONNECT method
func (c *Client) setupHTTPTunnel(ctx context.Context, target net.Destination, dialer internet.Dialer, firstPayload []byte) (net.Conn, error) {
	handler, ok := dialer.(*outbound.Handler)
	if !ok {
		panic("dialer is not *outbound.Handler")
	}
	if handler.MuxEnabled() {
		return nil, newError("mux enabled")
	}
	if handler.TransportLayerEnabled() {
		return nil, newError("transport layer enabled")
	}
	streamSettings := handler.StreamSettings()
	if streamSettings == nil || streamSettings.SecurityType != "exclave.core.transport.internet.tls.Config" {
		return nil, newError("tls not enabled")
	}
	tlsSettings, ok := streamSettings.SecuritySettings.(*v2tls.Config)
	if !ok {
		return nil, newError("tls not enabled")
	}

	// The setup context below ends when this function returns; a datagram tunnel
	// keeps receiving on the caller's context.
	tunnelCtx := ctx
	ctx, cancel := context.WithCancel(ctx)
	c.ctxLock.Lock()
	clientCtx := c.ctx
	stop := context.AfterFunc(clientCtx, cancel)
	c.ctxLock.Unlock()
	defer func() {
		stop()
		cancel()
	}()

	clientConn, err := c.getOrDialConn(ctx, dialer, tlsSettings)
	if err != nil {
		return nil, err
	}

	select {
	case <-clientConn.ReceivedSettings():
	case <-clientConn.Context().Done():
		c.closeCachedConn(clientConn)
		return nil, clientConn.Context().Err()
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	if target.Network == net.Network_UDP && !clientConn.Settings().EnableExtendedConnect {
		return nil, newError("extended connect not supported")
	}

	stream, err := clientConn.OpenRequestStream(ctx)
	if err != nil {
		c.closeIfConnDead(clientConn)
		return nil, err
	}

	var req *http.Request
	if target.Network == net.Network_UDP {
		var targetHost string
		if target.Address.Family().IsDomain() {
			targetHost = target.Address.Domain()
		} else {
			targetHost = target.Address.IP().String()
		}
		rawURL, err := c.uriTemplate.Expand(uritemplate.Values{
			"target_host": uritemplate.String(targetHost),
			"target_port": uritemplate.String(target.Port.String()),
		})
		if err != nil {
			return nil, err
		}
		u, err := url.Parse(rawURL)
		if err != nil {
			return nil, err
		}
		req = &http.Request{
			Method: http.MethodConnect,
			Proto:  "connect-udp",
			URL:    u,
			Header: make(http.Header),
			Host:   u.Host,
		}
		req.Header.Set("capsule-protocol", "?1")
	} else {
		req = &http.Request{
			Method: http.MethodConnect,
			URL:    &url.URL{Host: target.NetAddr()},
			Header: make(http.Header),
			Host:   target.NetAddr(),
		}
	}

	if c.config.Username != nil || c.config.Password != nil {
		auth := c.config.GetUsername() + ":" + c.config.GetPassword()
		req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(auth)))
	}
	headers := c.config.GetHeaders()
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	req = req.WithContext(ctx)

	if err := stream.SendRequestHeader(req); err != nil {
		stream.CancelRead(0)
		stream.CancelWrite(0)
		stream.Close()
		c.closeIfConnDead(clientConn)
		return nil, err
	}
	var wg sync.WaitGroup
	var pErr error
	wg.Go(func() {
		switch {
		case target.Network == net.Network_UDP && clientConn.Settings().EnableDatagrams:
			// https://github.com/quic-go/quic-go/blob/1dbb5a9c64e137e025976d430776428c59a0cb82/http3/conn.go#L385-L389
			// Disable fast open for now.
			// b := composeDatagram(firstPayload)
			// pErr = stream.SendDatagram(b.Bytes())
			// b.Release()
		case target.Network == net.Network_UDP:
			b := composeCapsule(firstPayload)
			_, pErr = stream.Write(b.Bytes())
			b.Release()
		default:
			_, pErr = stream.Write(firstPayload)
		}
	})
	stopRead := context.AfterFunc(ctx, func() {
		stream.CancelRead(0)
		stream.CancelWrite(0)
	})
	resp, err := stream.ReadResponse() // nolint: bodyclose
	stopped := stopRead()
	if err != nil {
		stream.CancelRead(0)
		stream.CancelWrite(0)
		stream.Close()
		wg.Wait()
		c.closeIfConnDead(clientConn)
		return nil, err
	}
	if !stopped {
		resp.Body.Close()
		stream.CancelRead(0)
		stream.CancelWrite(0)
		stream.Close()
		wg.Wait()
		return nil, ctx.Err()
	}
	wg.Wait()
	if pErr != nil {
		resp.Body.Close()
		stream.CancelRead(0)
		stream.CancelWrite(0)
		stream.Close()
		c.closeIfConnDead(clientConn)
		return nil, pErr
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		resp.Body.Close()
		stream.CancelRead(0)
		stream.Close()
		return nil, newError("Proxy responded with non 2xx code: " + resp.Status)
	}
	http3Conn := &http3Conn{
		stream: stream,
		body:   resp.Body,
	}
	if target.Network == net.Network_UDP && clientConn.Settings().EnableDatagrams {
		// Fast open is disabled, ​call SendDatagram after ReadResponse.
		b := composeDatagram(firstPayload)
		pErr = stream.SendDatagram(b.Bytes())
		b.Release()
		if pErr != nil {
			resp.Body.Close()
			stream.CancelRead(0)
			stream.CancelWrite(0)
			stream.Close()
			c.closeIfConnDead(clientConn)
			return nil, pErr
		}
		return &http3PacketConn{
			ctx:       tunnelCtx,
			http3Conn: http3Conn,
		}, nil
	} else {
		return http3Conn, nil
	}
}

type http3PacketConn struct {
	*http3Conn
	ctx context.Context
}

func (c *http3PacketConn) readDatagram(p []byte) (int, error) {
	payload, err := c.stream.ReceiveDatagram(c.ctx)
	if err != nil {
		return 0, err
	}
	if len(p) < len(payload) {
		return 0, io.ErrShortBuffer
	}
	return copy(p, payload), nil
}

func (c *http3PacketConn) writeDatagram(p []byte) (int, error) {
	err := c.stream.SendDatagram(p)
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

type http3Conn struct {
	stream *http3.RequestStream
	body   io.ReadCloser
}

func (c *http3Conn) Read(p []byte) (n int, err error) {
	return c.stream.Read(p)
}

func (c *http3Conn) Write(p []byte) (n int, err error) {
	return c.stream.Write(p)
}

func (c *http3Conn) RemoteAddr() net.Addr {
	return &net.UDPAddr{
		IP:   []byte{0, 0, 0, 0},
		Port: 0,
	}
}

func (c *http3Conn) LocalAddr() net.Addr {
	return &net.UDPAddr{
		IP:   []byte{0, 0, 0, 0},
		Port: 0,
	}
}

func (c *http3Conn) SetDeadline(t time.Time) error {
	return c.stream.SetDeadline(t)
}

func (c *http3Conn) SetReadDeadline(t time.Time) error {
	return c.stream.SetReadDeadline(t)
}

func (c *http3Conn) SetWriteDeadline(t time.Time) error {
	return c.stream.SetWriteDeadline(t)
}

func (c *http3Conn) Close() error {
	c.body.Close()
	c.stream.CancelRead(0)
	return c.stream.Close()
}

func init() {
	common.Must(common.RegisterConfig((*ClientConfig)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		return NewClient(ctx, config.(*ClientConfig))
	}))
}
