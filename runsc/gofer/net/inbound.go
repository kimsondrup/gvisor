// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package net

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
	"gvisor.dev/gvisor/runsc/gofer/net/egressfilter"
	"gvisor.dev/gvisor/runsc/gofer/net/listeners"
)

const (
	// inboundDialTimeout limits how long the sandbox can take to accept a
	// connection.
	inboundDialTimeout = 10 * time.Second

	// inboundRetryInterval is the time between attempts to open host sockets
	// that could not be opened.
	inboundRetryInterval = time.Second

	// tupleRetryInterval is the time between attempts to connect from an address
	// and port that an earlier connection still uses.
	tupleRetryInterval = 5 * time.Millisecond

	// inboundTimeWait replaces the default TIME_WAIT period. Packets between
	// netgofer and the sandbox cannot arrive late, and a longer period blocks
	// clients that use a port again.
	inboundTimeWait = time.Millisecond

	// inboundDrainTimeout limits how long a client can take to receive the last
	// data after the sandbox reset the connection.
	inboundDrainTimeout = time.Second

	// inboundStallTimeout limits how long a client can acknowledge no data after the
	// server is gone. Linux waits about as long for a closed socket.
	inboundStallTimeout = 2 * time.Minute

	// smallBufferSize is the size of the send and receive buffers of a connection
	// to the sandbox. A peer that takes no data can keep them full.
	smallBufferSize = 128 << 10

	// largeSendBufferSize and largeReceiveBufferSize replace smallBufferSize for a
	// connection that transferred largeBufferThreshold bytes in largeBufferPeriod.
	// Small buffers make a connection slower.
	largeSendBufferSize    = 1 << 20
	largeReceiveBufferSize = 4 << 20
	largeBufferThreshold   = 1 << 20
	largeBufferPeriod      = time.Second

	// maxLargeBufferConns is the maximum number of connections with large buffers.
	maxLargeBufferConns = 128

	// maxHostSockets is the maximum number of host sockets. A listener can need
	// a socket for each IP version.
	maxHostSockets = 2 * listeners.Max
)

var (
	// hairpinIPv4 and hairpinIPv6 are the source addresses for connections from
	// the pod to itself. The sandbox drops packets that arrive from outside with
	// one of its own addresses as the source.
	hairpinIPv4 = netip.MustParseAddr("169.254.77.1")
	hairpinIPv6 = netip.MustParseAddr("fd69:254:77::1")

	errTupleInUse   = errors.New("address and port still in use")
	errSandboxReset = errors.New("the sandbox reset the connection")
)

// hostAddr is the address of a host socket.
type hostAddr struct {
	netip.AddrPort
	udp bool
}

// String implements fmt.Stringer.
func (a hostAddr) String() string {
	if a.udp {
		return "udp " + a.AddrPort.String()
	}
	return "tcp " + a.AddrPort.String()
}

// inboundProxy forwards connections from the host network to the sandbox. It
// has a host socket for each port that the sandbox listens on, and connects to
// the sandbox from the address of the client.
type inboundProxy struct {
	st *stack.Stack

	// file receives the messages of package listeners from the sentry.
	file *os.File

	// addrs are the addresses of the network namespace, without loopback and
	// link-local addresses. Host sockets only use these addresses.
	addrs []netip.Addr

	// egressFilter decides which clients the sandbox can send datagrams to.
	egressFilter *egressfilter.Filter

	// excludedPorts are ports on which netgofer never listens.
	excludedPorts []uint16

	// conns limits the number of TCP connections.
	conns *connLimiter

	// largeBuffers has an element for each connection with large buffers.
	largeBuffers chan struct{}

	// udpIdleTimeout is how long the sandbox can send datagrams to a hairpin
	// client after the last datagram.
	udpIdleTimeout time.Duration

	// keepAlive is the time between checks of the client, and between checks that
	// the sandbox still has a connection that it closed for writing.
	keepAlive time.Duration

	// stallTimeout limits how long a client can acknowledge no data after the
	// connection to the sandbox ended.
	stallTimeout time.Duration

	// rejectLog is for messages that a client or the sandbox can cause.
	rejectLog log.Logger

	// listenLog is for host sockets that could not be opened.
	listenLog log.Logger

	// excludeLog is for listeners on excludedPorts.
	excludeLog log.Logger

	// sockets are the open host sockets. Only run uses it.
	sockets map[hostAddr]io.Closer

	udpMu sync.RWMutex
	// udpServers are the open UDP host sockets.
	//
	// +checklocks:udpMu
	udpServers map[netip.AddrPort]*udpServer
	// outboundUDP are the flows that the sandbox started from addresses without
	// a udpServer.
	//
	// +checklocks:udpMu
	outboundUDP map[netip.AddrPort]map[*gonet.UDPConn]struct{}

	wg sync.WaitGroup
}

// newInboundProxy returns an inboundProxy that reads messages from fd and takes
// ownership of it. It must be called before the seccomp filters are installed.
func newInboundProxy(st *stack.Stack, fd int, egressFilter *egressfilter.Filter, maxConns int, udpIdleTimeout time.Duration) (*inboundProxy, error) {
	if err := unix.SetNonblock(fd, true); err != nil {
		return nil, fmt.Errorf("setting O_NONBLOCK: %w", err)
	}
	p := &inboundProxy{
		st:             st,
		file:           os.NewFile(uintptr(fd), "listeners"),
		egressFilter:   egressFilter,
		conns:          newConnLimiter(maxConns),
		largeBuffers:   make(chan struct{}, maxLargeBufferConns),
		udpIdleTimeout: udpIdleTimeout,
		keepAlive:      keepAlivePeriod,
		stallTimeout:   inboundStallTimeout,
		rejectLog:      log.BasicRateLimitedLogger(time.Second),
		listenLog:      log.BasicRateLimitedLogger(time.Minute),
		excludeLog:     log.BasicRateLimitedLogger(time.Minute),
		sockets:        make(map[hostAddr]io.Closer),
		udpServers:     make(map[netip.AddrPort]*udpServer),
		outboundUDP:    make(map[netip.AddrPort]map[*gonet.UDPConn]struct{}),
	}
	ifAddrs, err := net.InterfaceAddrs()
	if err != nil {
		_ = p.file.Close()
		return nil, fmt.Errorf("getting interface addresses: %w", err)
	}
	for _, a := range ifAddrs {
		prefix, err := netip.ParsePrefix(a.String())
		if err != nil {
			_ = p.file.Close()
			return nil, fmt.Errorf("parsing interface address: %w", err)
		}
		if a := prefix.Addr(); !a.IsLoopback() && !a.IsLinkLocalUnicast() {
			p.addrs = append(p.addrs, a)
		}
	}
	timeWait := tcpip.TCPTimeWaitTimeoutOption(inboundTimeWait)
	if err := st.SetTransportProtocolOption(tcp.ProtocolNumber, &timeWait); err != nil {
		_ = p.file.Close()
		return nil, fmt.Errorf("setting TIME_WAIT timeout: %v", err)
	}
	return p, nil
}

// run opens and closes host sockets to match the messages from the sentry. It
// returns after ctx is done and all connections are closed.
func (p *inboundProxy) run(ctx context.Context) {
	defer p.wg.Wait()
	defer p.update(ctx, nil)
	defer func() { _ = p.file.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = p.file.SetReadDeadline(time.Unix(1, 0)) })
	defer stop()

	var want map[hostAddr]struct{}
	buf := make([]byte, listeners.MaxMessageSize)
	for {
		n, err := p.file.Read(buf)
		if ctx.Err() != nil {
			return
		}
		switch {
		case errors.Is(err, os.ErrDeadlineExceeded):
		case err != nil:
			log.Infof("No more listener messages: %v", err)
			// The sandbox is exiting. Keep the current sockets until then.
			<-ctx.Done()
			return
		default:
			ls, err := listeners.Unmarshal(buf[:n])
			if err != nil {
				p.rejectLog.Warningf("Ignoring listener message: %v", err)
				continue
			}
			want = p.hostAddrs(ls)
		}
		var deadline time.Time
		if !p.update(ctx, want) {
			deadline = time.Now().Add(inboundRetryInterval)
		}
		if err := p.file.SetReadDeadline(deadline); err != nil {
			log.Warningf("Setting listener read deadline: %v", err)
		}
		if ctx.Err() != nil {
			return
		}
	}
}

// hostAddrs returns the host sockets for ls, which comes from the sandbox and
// is not trusted.
func (p *inboundProxy) hostAddrs(ls []listeners.Listener) map[hostAddr]struct{} {
	addrs := make(map[hostAddr]struct{})
	for _, l := range ls {
		if slices.Contains(p.excludedPorts, l.Port) {
			p.excludeLog.Warningf("The sandbox listens on port %d, but netgofer does not forward it because of --netgofer-inbound-exclude-ports", l.Port)
			continue
		}
		for _, a := range p.addrs {
			// A socket that is bound to all addresses would also take the port on
			// the loopback addresses, which other processes in the network namespace
			// can use.
			if l.Addr.IsValid() {
				if l.Addr != a {
					continue
				}
			} else if (a.Is4() && !l.IPv4) || (a.Is6() && !l.IPv6) {
				continue
			}
			if len(addrs) == maxHostSockets {
				p.rejectLog.Warningf("Too many listeners, ignoring port %d and later ones", l.Port)
				return addrs
			}
			addrs[hostAddr{AddrPort: netip.AddrPortFrom(a, l.Port), udp: l.UDP}] = struct{}{}
		}
	}
	return addrs
}

// update opens and closes host sockets so that they match want. It returns
// false if it could not open all of them.
func (p *inboundProxy) update(ctx context.Context, want map[hostAddr]struct{}) bool {
	for a, s := range p.sockets {
		if _, ok := want[a]; !ok {
			_ = s.Close()
			delete(p.sockets, a)
			log.Debugf("Stopped listening on %v", a)
		}
	}
	ok := true
	for a := range want {
		if p.sockets[a] != nil {
			continue
		}
		s, err := p.listen(ctx, a)
		if err != nil {
			p.listenLog.Warningf("Listening on %v: %v", a, err)
			ok = false
			continue
		}
		p.sockets[a] = s
		log.Debugf("Listening on %v", a)
	}
	return ok
}

// listen opens a host socket and starts to forward its traffic.
func (p *inboundProxy) listen(ctx context.Context, a hostAddr) (io.Closer, error) {
	if a.udp {
		sock, err := listenUDP(a.AddrPort)
		if err != nil {
			return nil, err
		}
		s := newUDPServer(p, sock, a.AddrPort)
		p.addUDPServer(s)
		p.wg.Go(s.serve)
		return s, nil
	}
	l, err := listenTCP(a.AddrPort)
	if err != nil {
		return nil, err
	}
	p.wg.Go(func() { p.serveTCP(ctx, l, a.AddrPort) })
	return l, nil
}

func (p *inboundProxy) serveTCP(ctx context.Context, l *tcpHostListener, dst netip.AddrPort) {
	for {
		hostConn, client, err := l.accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			p.rejectLog.Warningf("Accepting inbound connection: %v", err)
			// Wait for other connections to close if there are no FDs left.
			time.Sleep(10 * time.Millisecond)
			continue
		}
		// In the sandbox, a loopback or hairpin address would not be the address of
		// this client.
		if client.Addr().IsLoopback() || isHairpinAddr(client.Addr()) {
			resetHostConn(hostConn)
			continue
		}
		if !p.conns.acquire(dst.Port()) {
			p.rejectLog.Warningf("Rejecting inbound connection from %v to %v: too many connections (limit %d for all ports)", client, dst, p.conns.max)
			resetHostConn(hostConn)
			continue
		}
		p.wg.Go(func() {
			defer p.conns.release(dst.Port())
			p.proxyTCP(ctx, hostConn, client, dst)
		})
	}
}

// proxyTCP forwards one TCP connection from the host network to the sandbox.
func (p *inboundProxy) proxyTCP(ctx context.Context, hostConn *net.TCPConn, client, dst netip.AddrPort) {
	dialCtx, cancel := context.WithTimeout(ctx, inboundDialTimeout)
	defer cancel()
	c, err := p.dialSandboxTCP(dialCtx, p.sandboxPeer(client, dst), dst)
	if err != nil {
		p.rejectLog.Warningf("Connecting %v to %v in the sandbox: %v", client, dst, err)
		// The client sees the same as for a port without a listener.
		resetHostConn(hostConn)
		return
	}
	defer c.releaseLargeBuffers()
	stop := context.AfterFunc(ctx, func() {
		_ = c.Close()
		_ = hostConn.Close()
	})
	defer stop()

	if err := p.spliceInbound(c, hostConn); err != nil {
		// The connection ended with a reset, so reset the other side too.
		c.ep.SocketOptions().SetLinger(tcpip.LingerOption{Enabled: true})
		_ = c.Close()
		resetHostConn(hostConn)
		return
	}
	_ = c.Close()
	_ = hostConn.Close()
}

// spliceInbound copies data in both directions and passes half-closes on. It
// returns an error if the connection must be reset.
func (p *inboundProxy) spliceInbound(c *sandboxTCPConn, hostConn *net.TCPConn) error {
	copyOneWay := func(dst io.Writer, src io.Reader, closeWrite func() error) <-chan error {
		done := make(chan error, 1)
		go func() {
			err := copyStream(dst, src)
			if err == nil {
				err = closeWrite()
			}
			done <- err
		}()
		return done
	}
	// The copies do not notice that the sandbox reset the connection while they
	// wait for the client.
	stop := c.onHangup(func() {
		if c.wasReset() {
			_ = hostConn.SetReadDeadline(time.Unix(1, 0))
			_ = hostConn.SetWriteDeadline(time.Now().Add(inboundDrainTimeout))
		}
	})
	defer stop()
	toSandbox := copyOneWay(c, hostConn, c.CloseWrite)
	toHost := copyOneWay(hostConn, c, func() error {
		// If the other copy got the error of the reset, this one got EOF.
		if c.wasReset() {
			return errSandboxReset
		}
		return hostConn.CloseWrite()
	})
	monitor := clientMonitor{p: p, c: c, hostConn: hostConn}
	stopMonitor := monitor.start()
	defer stopMonitor()
	select {
	case err := <-toSandbox:
		if err != nil && !c.ended() {
			return err
		}
		// If the connection to the sandbox ended, the sandbox can have sent data
		// before that. An HTTP server does this if it rejects a large request.
		return <-toHost
	case err := <-toHost:
		if err != nil {
			return err
		}
		// The monitor finds out if the sandbox forgets the connection. Nothing else
		// shows that to the client.
		stop := c.onHangup(func() { _ = hostConn.SetReadDeadline(time.Unix(1, 0)) })
		defer stop()
		if err := <-toSandbox; err != nil && !c.ended() {
			return err
		}
		// The client can still be receiving the last data from the host socket. A
		// reset would discard that data.
		return nil
	}
}

// clientMonitor ends a connection if the client is gone or does not take data.
// The copies only notice that while they use the host socket.
type clientMonitor struct {
	p        *inboundProxy
	c        *sandboxTCPConn
	hostConn *net.TCPConn

	// timer calls check. It is only used by check after start returns.
	timer *time.Timer
	// ready is closed when timer is set.
	ready chan struct{}

	keepAlive bool
	// acked is the number of bytes that the client acknowledged, and progress is
	// when that number changed or the sandbox still had the connection.
	acked    uint64
	progress time.Time
}

// start calls check periodically until the host connection is closed or the
// returned function is called.
func (m *clientMonitor) start() func() bool {
	m.ready = make(chan struct{})
	m.timer = time.AfterFunc(m.p.keepAlive, m.check)
	close(m.ready)
	return m.timer.Stop
}

func (m *clientMonitor) check() {
	<-m.ready
	acked, gone, err := hostConnStatus(m.hostConn)
	if err != nil {
		return
	}
	if gone {
		_ = m.c.SetDeadline(time.Unix(1, 0))
		return
	}
	now := time.Now()
	if !m.c.ended() || acked != m.acked {
		m.acked, m.progress = acked, now
	} else if now.Sub(m.progress) >= m.p.stallTimeout {
		_ = m.hostConn.SetWriteDeadline(time.Unix(1, 0))
		return
	}
	if !m.keepAlive && m.c.peerClosedWrite() {
		// If the sandbox closed the connection completely, it forgets the
		// connection after some time. Only a packet to the sandbox shows that.
		m.keepAlive = true
		m.c.startKeepAlive(m.p.keepAlive)
	}
	m.timer.Reset(m.p.keepAlive)
}

// sandboxTCPConn is a TCP connection to the sandbox.
type sandboxTCPConn struct {
	*gonet.TCPConn
	wq *waiter.Queue
	ep tcpip.Endpoint

	// largeBuffers is inboundProxy.largeBuffers.
	largeBuffers chan struct{}
	// transferred is the number of bytes in both directions since periodStart,
	// which is in nanoseconds since the Unix epoch. If both copies start a new
	// period at once, some bytes are not counted.
	transferred atomic.Int64
	periodStart atomic.Int64
	bufferState atomic.Uint32
}

// Values of sandboxTCPConn.bufferState.
const (
	smallBuffers uint32 = iota
	largeBuffers
	// releasedBuffers means that the connection ended and must not get large
	// buffers anymore.
	releasedBuffers
)

// Read implements net.Conn.
func (c *sandboxTCPConn) Read(b []byte) (int, error) {
	n, err := c.TCPConn.Read(b)
	c.addTransferred(n)
	return n, err
}

// Write implements net.Conn.
func (c *sandboxTCPConn) Write(b []byte) (int, error) {
	n, err := c.TCPConn.Write(b)
	c.addTransferred(n)
	return n, err
}

// addTransferred counts n bytes, and gives the connection large buffers if it is
// fast enough, unless too many connections have them. The connection keeps
// them until it ends, because the sandbox can always use the window that it got.
func (c *sandboxTCPConn) addTransferred(n int) {
	if c.bufferState.Load() != smallBuffers {
		return
	}
	if now := time.Now().UnixNano(); now-c.periodStart.Load() >= int64(largeBufferPeriod) {
		c.periodStart.Store(now)
		c.transferred.Store(0)
	}
	if c.transferred.Add(int64(n)) < largeBufferThreshold {
		return
	}
	select {
	case c.largeBuffers <- struct{}{}:
	default:
		return
	}
	if !c.bufferState.CompareAndSwap(smallBuffers, largeBuffers) {
		// The copy of the other direction was faster, or the connection ended.
		<-c.largeBuffers
		return
	}
	c.ep.SocketOptions().SetSendBufferSize(largeSendBufferSize, true /* notify */)
	c.ep.SocketOptions().SetReceiveBufferSize(largeReceiveBufferSize, true /* notify */)
}

// releaseLargeBuffers lets another connection use large buffers. A copy can still
// use c after that.
func (c *sandboxTCPConn) releaseLargeBuffers() {
	if c.bufferState.Swap(releasedBuffers) == largeBuffers {
		<-c.largeBuffers
	}
}

// ended returns true if the connection does not exist anymore. After a reset, the
// state is StateClose if the sandbox closed the connection for writing before.
func (c *sandboxTCPConn) ended() bool {
	state := tcp.EndpointState(c.ep.State())
	return state == tcp.StateError || state == tcp.StateClose
}

// wasReset returns true if the connection ended before the sandbox closed it for
// writing, so data can be missing. Otherwise the state is StateClose.
func (c *sandboxTCPConn) wasReset() bool {
	return tcp.EndpointState(c.ep.State()) == tcp.StateError
}

// peerClosedWrite returns true if the sandbox closed the connection for writing
// and this side did not.
func (c *sandboxTCPConn) peerClosedWrite() bool {
	return tcp.EndpointState(c.ep.State()) == tcp.StateCloseWait
}

// onHangup calls f if the connection ends. The returned function stops this.
func (c *sandboxTCPConn) onHangup(f func()) func() {
	entry := waiter.NewFunctionEntry(waiter.EventErr|waiter.EventHUp, func(waiter.EventMask) { f() })
	c.wq.EventRegister(&entry)
	if c.ended() {
		f()
	}
	return func() { c.wq.EventUnregister(&entry) }
}

// startKeepAlive makes the connection end if the sandbox forgets it.
func (c *sandboxTCPConn) startKeepAlive(interval time.Duration) {
	idleOpt, intervalOpt := tcpip.KeepaliveIdleOption(interval), tcpip.KeepaliveIntervalOption(interval)
	_ = c.ep.SetSockOpt(&idleOpt)
	_ = c.ep.SetSockOpt(&intervalOpt)
	c.ep.SocketOptions().SetKeepAlive(true)
}

// dialSandboxTCP connects to dst in the sandbox with src as the local address.
func (p *inboundProxy) dialSandboxTCP(ctx context.Context, src, dst netip.AddrPort) (*sandboxTCPConn, error) {
	for {
		c, err := p.tryDialSandboxTCP(ctx, src, dst)
		if !errors.Is(err, errTupleInUse) {
			return c, err
		}
		// The client uses its port again, but the previous connection to the
		// sandbox is not completely closed yet.
		select {
		case <-ctx.Done():
			return nil, err
		case <-time.After(tupleRetryInterval):
		}
	}
}

func (p *inboundProxy) tryDialSandboxTCP(ctx context.Context, src, dst netip.AddrPort) (*sandboxTCPConn, error) {
	var wq waiter.Queue
	ep, tcpipErr := p.st.NewEndpoint(tcp.ProtocolNumber, networkProtocol(dst.Addr()), &wq)
	if tcpipErr != nil {
		return nil, fmt.Errorf("creating endpoint: %v", tcpipErr)
	}
	// A client can connect from one port to several ports of the sandbox.
	ep.SocketOptions().SetReuseAddress(true)
	ep.SocketOptions().SetSendBufferSize(smallBufferSize, true /* notify */)
	// Without notify, the handshake chooses a window scale that lets the buffer
	// become larger later.
	ep.SocketOptions().SetReceiveBufferSize(smallBufferSize, false /* notify */)
	entry, notifyCh := waiter.NewChannelEntry(waiter.WritableEvents | waiter.EventErr | waiter.EventHUp)
	wq.EventRegister(&entry)
	defer wq.EventUnregister(&entry)
	if err := ep.Bind(fullAddress(src)); err != nil {
		ep.Close()
		return nil, fmt.Errorf("bind: %v", err)
	}
	err := ep.Connect(fullAddress(dst))
	if _, ok := err.(*tcpip.ErrConnectStarted); ok {
		select {
		case <-ctx.Done():
			ep.Abort()
			return nil, ctx.Err()
		case <-notifyCh:
		}
		err = ep.LastError()
	}
	if err != nil {
		ep.Close()
		if _, ok := err.(*tcpip.ErrBadLocalAddress); ok {
			return nil, errTupleInUse
		}
		return nil, fmt.Errorf("connect: %v", err)
	}
	// With notify, the buffer does not become larger automatically.
	ep.SocketOptions().SetReceiveBufferSize(smallBufferSize, true /* notify */)
	return &sandboxTCPConn{
		TCPConn:      gonet.NewTCPConn(&wq, ep),
		wq:           &wq,
		ep:           ep,
		largeBuffers: p.largeBuffers,
	}, nil
}

func resetHostConn(c *net.TCPConn) {
	_ = c.SetLinger(0)
	_ = c.Close()
}

// sandboxPeer returns the source address for traffic from client to dst.
func (p *inboundProxy) sandboxPeer(client, dst netip.AddrPort) netip.AddrPort {
	if !slices.Contains(p.addrs, client.Addr()) {
		return client
	}
	if dst.Addr().Is4() {
		return netip.AddrPortFrom(hairpinIPv4, client.Port())
	}
	return netip.AddrPortFrom(hairpinIPv6, client.Port())
}

// isHairpinAddr returns true if a replaces the addresses of the pod in the
// sandbox. A client outside the pod must not use it.
func isHairpinAddr(a netip.Addr) bool {
	return a == hairpinIPv4 || a == hairpinIPv6
}

// connLimiter limits the number of connections. One port cannot use the whole
// limit, so a server that is stuck or under attack does not make the other
// ports of the sandbox unreachable.
type connLimiter struct {
	max int

	mu sync.Mutex
	// total is the sum of the values in byPort.
	//
	// +checklocks:mu
	total int
	// +checklocks:mu
	byPort map[uint16]int
}

func newConnLimiter(max int) *connLimiter {
	return &connLimiter{max: max, byPort: make(map[uint16]int)}
}

// acquire returns false if port cannot have another connection. If less than an
// eighth of the limit is free, each port can only have as many connections as
// are free. The free part then gets smaller with each busy port, but does not
// become empty.
func (l *connLimiter) acquire(port uint16) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	free := l.max - l.total
	if free <= 0 || (free <= l.max/8 && l.byPort[port] >= free) {
		return false
	}
	l.total++
	l.byPort[port]++
	return true
}

func (l *connLimiter) release(port uint16) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.total--
	if l.byPort[port]--; l.byPort[port] == 0 {
		delete(l.byPort, port)
	}
}

func fullAddress(a netip.AddrPort) tcpip.FullAddress {
	return tcpip.FullAddress{NIC: defaultNICID, Addr: a.Addr(), Port: a.Port()}
}

func networkProtocol(a netip.Addr) tcpip.NetworkProtocolNumber {
	if a.Is4() {
		return ipv4.ProtocolNumber
	}
	return ipv6.ProtocolNumber
}
