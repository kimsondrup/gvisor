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
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/loopback"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/gofer/net/egressfilter"
	"gvisor.dev/gvisor/runsc/gofer/net/listeners"
)

const inboundTestTimeout = 5 * time.Second

// inboundTest is a sandbox stack that has the addresses of the host, like a
// sandbox that shares the addresses of its pod.
type inboundTest struct {
	st *stack.Stack
	// addr is an IPv4 address of the host. addr6 is an IPv6 address of the host,
	// or the zero Addr if the host has none.
	addr  netip.Addr
	addr6 netip.Addr
	fd    int
}

// hostTestAddrs returns the addresses of the host that inboundProxy uses.
func hostTestAddrs(t *testing.T) []netip.Addr {
	t.Helper()
	ifAddrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatalf("net.InterfaceAddrs(): %v", err)
	}
	var addrs []netip.Addr
	for _, a := range ifAddrs {
		p, err := netip.ParsePrefix(a.String())
		if err == nil && !p.Addr().IsLoopback() && !p.Addr().IsLinkLocalUnicast() {
			addrs = append(addrs, p.Addr())
		}
	}
	return addrs
}

// setupInboundTest gives st the first address of the host for each IP version.
func setupInboundTest(t *testing.T, st *stack.Stack, fd int) *inboundTest {
	t.Helper()
	it := &inboundTest{st: st, fd: fd}
	for _, a := range hostTestAddrs(t) {
		if a.Is4() && !it.addr.IsValid() {
			it.addr = a
		} else if a.Is6() && !it.addr6.IsValid() {
			it.addr6 = a
		}
	}
	if !it.addr.IsValid() {
		t.Skip("the host has no external IPv4 address")
	}
	for _, a := range []netip.Addr{it.addr, it.addr6} {
		if !a.IsValid() {
			continue
		}
		if err := st.AddProtocolAddress(1, tcpip.ProtocolAddress{
			Protocol:          networkProtocol(a),
			AddressWithPrefix: netip.PrefixFrom(a, a.BitLen()),
		}, stack.AddressProperties{}); err != nil {
			t.Fatalf("AddProtocolAddress(): %v", err)
		}
	}
	// Replies must come from the addresses of the host.
	for _, a := range []netip.Addr{testClientAddr4, testClientAddr6} {
		if err := st.RemoveAddress(1, a); err != nil {
			t.Fatalf("RemoveAddress(): %v", err)
		}
	}
	return it
}

func newInboundTest(t *testing.T, n *Netgofer) *inboundTest {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("unix.Socketpair(): %v", err)
	}
	t.Cleanup(func() { _ = unix.Close(fds[1]) })
	n.listenersFD = fds[0]
	return setupInboundTest(t, startInProcessProxy(t, n), fds[1])
}

func (it *inboundTest) send(t *testing.T, msg []byte) {
	t.Helper()
	if _, err := unix.Write(it.fd, msg); err != nil {
		t.Fatalf("sending listeners: %v", err)
	}
}

// freePort returns a port that no host socket uses.
func freePort(t *testing.T) uint16 {
	t.Helper()
	l, err := net.Listen("tcp4", ":0")
	if err != nil {
		t.Fatalf("net.Listen(): %v", err)
	}
	defer l.Close()
	return uint16(l.Addr().(*net.TCPAddr).Port)
}

// serve accepts sandbox connections on port and calls handle for each.
func (it *inboundTest) serve(t *testing.T, port uint16, handle func(net.Conn)) {
	t.Helper()
	// An IPv6 socket without IPV6_V6ONLY accepts both IP versions.
	l, err := gonet.ListenTCP(it.st, tcpip.FullAddress{NIC: 1, Port: port}, ipv6.ProtocolNumber)
	if err != nil {
		t.Fatalf("gonet.ListenTCP(): %v", err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go handle(c)
		}
	}()
}

// dial connects to port on addr, and waits for netgofer to listen on it.
func dial(t *testing.T, addr netip.Addr, port uint16) *net.TCPConn {
	t.Helper()
	deadline := time.Now().Add(inboundTestTimeout)
	for {
		c, err := net.DialTimeout("tcp", netip.AddrPortFrom(addr, port).String(), inboundTestTimeout)
		if err == nil {
			_ = c.SetDeadline(time.Now().Add(inboundTestTimeout))
			t.Cleanup(func() { _ = c.Close() })
			return c.(*net.TCPConn)
		}
		if time.Now().After(deadline) {
			t.Fatalf("net.Dial(): %v", err)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func wantReset(t *testing.T, c net.Conn) {
	t.Helper()
	if n, err := c.Read(make([]byte, 1)); !errors.Is(err, syscall.ECONNRESET) {
		t.Errorf("Read() = %d, %v, want ECONNRESET", n, err)
	}
}

func tcpListener(port uint16) []byte {
	return listeners.Marshal([]listeners.Listener{{Port: port, IPv4: true}})
}

func TestInboundTCP(t *testing.T) {
	t.Run("IPv4", func(t *testing.T) {
		it := newInboundTest(t, &Netgofer{})
		testInboundTCP(t, it, it.addr, hairpinIPv4)
	})
	t.Run("IPv6", func(t *testing.T) {
		it := newInboundTest(t, &Netgofer{})
		if !it.addr6.IsValid() {
			t.Skip("the host has no external IPv6 address")
		}
		testInboundTCP(t, it, it.addr6, hairpinIPv6)
	})
}

func testInboundTCP(t *testing.T, it *inboundTest, addr, wantPeer netip.Addr) {
	port := freePort(t)
	peers := make(chan string, 1)
	it.serve(t, port, func(c net.Conn) {
		defer c.Close()
		host, _, _ := net.SplitHostPort(c.RemoteAddr().String())
		peers <- host
		// Reply after the half-close.
		b, _ := io.ReadAll(c)
		_, _ = c.Write(append([]byte("got "), b...))
	})
	it.send(t, listeners.Marshal([]listeners.Listener{{Port: port, IPv4: true, IPv6: true}}))

	c := dial(t, addr, port)
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatalf("Write(): %v", err)
	}
	if err := c.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite(): %v", err)
	}
	if got, err := io.ReadAll(c); err != nil || string(got) != "got ping" {
		t.Errorf("ReadAll() = %q, %v, want %q", got, err, "got ping")
	}
	// The client has the address of the sandbox.
	if got, want := <-peers, wantPeer.String(); got != want {
		t.Errorf("sandbox sees client %s, want %s", got, want)
	}
}

func TestInboundReset(t *testing.T) {
	it := newInboundTest(t, &Netgofer{})
	port := freePort(t)
	it.serve(t, port, func(c net.Conn) { _, _ = io.Copy(c, c) })
	it.send(t, tcpListener(port))
	dial(t, it.addr, port)

	t.Run("loopback", func(t *testing.T) {
		// Another process can still use the port on the loopback address.
		l, err := net.Listen("tcp4", netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port).String())
		if err != nil {
			t.Fatalf("net.Listen(): %v", err)
		}
		_ = l.Close()
	})
	t.Run("no sandbox listener", func(t *testing.T) {
		other := freePort(t)
		it.send(t, tcpListener(other))
		wantReset(t, dial(t, it.addr, other))
	})
	t.Run("stopped listening", func(t *testing.T) {
		deadline := time.Now().Add(inboundTestTimeout)
		for {
			c, err := net.Dial("tcp4", netip.AddrPortFrom(it.addr, port).String())
			if errors.Is(err, syscall.ECONNREFUSED) {
				return
			}
			if err == nil {
				_ = c.Close()
			}
			if time.Now().After(deadline) {
				t.Fatalf("Dial() = %v, want ECONNREFUSED", err)
			}
			time.Sleep(5 * time.Millisecond)
		}
	})
}

func TestInboundMaxConns(t *testing.T) {
	it := newInboundTest(t, &Netgofer{maxActiveConns: 1})
	port := freePort(t)
	it.serve(t, port, func(c net.Conn) { _, _ = io.Copy(c, c) })
	it.send(t, tcpListener(port))

	first := dial(t, it.addr, port)
	echo := func() {
		t.Helper()
		if _, err := first.Write([]byte("x")); err != nil {
			t.Fatalf("Write(): %v", err)
		}
		if _, err := io.ReadFull(first, make([]byte, 1)); err != nil {
			t.Fatalf("Read(): %v", err)
		}
	}
	echo()
	wantReset(t, dial(t, it.addr, port))
	echo()
}

// TestConnLimiter checks that one port, or several, cannot use the whole limit.
func TestConnLimiter(t *testing.T) {
	const max = 4096
	l := newConnLimiter(max)
	fill := func(port uint16) int {
		n := 0
		for l.acquire(port) {
			n++
		}
		return n
	}
	first := fill(1)
	if first < max*3/4 || first >= max {
		t.Errorf("one port got %d of %d connections", first, max)
	}
	for port := uint16(2); port < 6; port++ {
		if n := fill(port); n == 0 {
			t.Errorf("port %d got no connection", port)
		}
	}
	for range first {
		l.release(1)
	}
	if n := fill(9); n < max/2 {
		t.Errorf("a new port got %d connections after the first port released %d", n, first)
	}
	if l := newConnLimiter(1); !l.acquire(1) || l.acquire(2) {
		t.Error("a limit of 1 does not allow exactly one connection")
	}
}

// TestInboundExcludedPort checks that netgofer never listens on an excluded port.
func TestInboundExcludedPort(t *testing.T) {
	p := inboundProxy{
		addrs:         []netip.Addr{testClientAddr4},
		excludedPorts: []uint16{15008},
		excludeLog:    log.Log(),
	}
	got := p.hostAddrs([]listeners.Listener{
		{Port: 15008, IPv4: true},
		{Port: 8080, IPv4: true},
	})
	want := hostAddr{AddrPort: netip.AddrPortFrom(testClientAddr4, 8080)}
	if _, ok := got[want]; !ok || len(got) != 1 {
		t.Errorf("hostAddrs() = %v, want only %v", got, want)
	}
}

// TestInboundPortInUse checks that netgofer listens on a port after another
// host socket stops using it.
func TestInboundPortInUse(t *testing.T) {
	it := newInboundTest(t, &Netgofer{})
	blocker, err := net.Listen("tcp4", ":0")
	if err != nil {
		t.Fatalf("net.Listen(): %v", err)
	}
	port := uint16(blocker.Addr().(*net.TCPAddr).Port)
	it.serve(t, port, func(c net.Conn) {
		_, _ = c.Write([]byte("x"))
		_ = c.Close()
	})
	it.send(t, tcpListener(port))
	time.Sleep(50 * time.Millisecond)
	_ = blocker.Close()
	if got, err := io.ReadAll(dial(t, it.addr, port)); err != nil || string(got) != "x" {
		t.Errorf("ReadAll() = %q, %v, want %q", got, err, "x")
	}
}

func TestInboundInvalidMessage(t *testing.T) {
	it := newInboundTest(t, &Netgofer{})
	port := freePort(t)
	it.serve(t, port, func(c net.Conn) { _ = c.Close() })
	it.send(t, []byte("invalid"))
	it.send(t, tcpListener(port))
	dial(t, it.addr, port)
}

// newInboundPeerTest returns an inboundTest and an address of another peer. The
// peer uses an address of this host, which the default egress filter blocks.
func newInboundPeerTest(t *testing.T) (*inboundTest, netip.Addr) {
	t.Helper()
	filter, err := egressfilter.New(egressfilter.Options{LocalAddrs: []netip.Addr{}})
	if err != nil {
		t.Fatalf("egressfilter.New(): %v", err)
	}
	addr, peerAddr := twoHostTestAddrs(t)
	it := newInboundTest(t, &Netgofer{egressFilter: filter, inboundAddrs: []netip.Addr{addr}})
	return it, peerAddr
}

// twoHostTestAddrs returns the address that setupInboundTest uses and another
// IPv4 address of the host.
func twoHostTestAddrs(t *testing.T) (netip.Addr, netip.Addr) {
	t.Helper()
	var addrs []netip.Addr
	for _, a := range hostTestAddrs(t) {
		if a.Is4() {
			addrs = append(addrs, a)
		}
	}
	if len(addrs) < 2 {
		t.Skip("the host has only one external IPv4 address")
	}
	return addrs[0], addrs[1]
}

// TestInboundSecondAddr checks that the pod can use all its addresses to connect
// to itself.
func TestInboundSecondAddr(t *testing.T) {
	addr, other := twoHostTestAddrs(t)
	it := newInboundTest(t, &Netgofer{})
	if err := it.st.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: netip.PrefixFrom(other, other.BitLen()),
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress(): %v", err)
	}
	port := freePort(t)
	it.serve(t, port, func(c net.Conn) {
		// A sandbox drops packets from its own addresses.
		if host, _, _ := net.SplitHostPort(c.RemoteAddr().String()); host == hairpinIPv4.String() {
			_, _ = io.Copy(c, c)
		}
		_ = c.Close()
	})
	it.send(t, tcpListener(port))
	dst := netip.AddrPortFrom(addr, port)
	dial(t, addr, port)
	d := net.Dialer{Timeout: inboundTestTimeout, LocalAddr: net.TCPAddrFromAddrPort(netip.AddrPortFrom(other, 0))}
	c, err := d.Dial("tcp4", dst.String())
	if err != nil {
		t.Fatalf("Dial(): %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(inboundTestTimeout))
	_, _ = c.Write([]byte("x"))
	if _, err := io.ReadFull(c, make([]byte, 1)); err != nil {
		t.Errorf("Read(): %v", err)
	}
}

// TestInboundTCPClientAddr checks that the sandbox sees the address of the
// client.
func TestInboundTCPClientAddr(t *testing.T) {
	it, peerAddr := newInboundPeerTest(t)
	port := freePort(t)
	it.serve(t, port, func(c net.Conn) {
		_, _ = io.WriteString(c, c.RemoteAddr().String())
		_ = c.Close()
	})
	it.send(t, tcpListener(port))
	dial(t, it.addr, port)
	d := net.Dialer{LocalAddr: net.TCPAddrFromAddrPort(netip.AddrPortFrom(peerAddr, 0))}
	c, err := d.Dial("tcp4", netip.AddrPortFrom(it.addr, port).String())
	if err != nil {
		t.Fatalf("Dial(): %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(inboundTestTimeout))
	if got, err := io.ReadAll(c); err != nil || string(got) != c.LocalAddr().String() {
		t.Errorf("sandbox sees client %q, %v, want %v", got, err, c.LocalAddr())
	}
}

// TestInboundReplyBeforeReset checks that a client gets the reply of a server
// that does not read the whole request.
func TestInboundReplyBeforeReset(t *testing.T) {
	it := newInboundTest(t, &Netgofer{})
	port := freePort(t)
	reply := bytes.Repeat([]byte("r"), 200)
	it.serve(t, port, func(c net.Conn) {
		_, _ = c.Read(make([]byte, 1))
		_, _ = c.Write(reply)
		_ = c.Close()
	})
	it.send(t, tcpListener(port))
	for range 50 {
		c := dial(t, it.addr, port)
		go func() {
			b := make([]byte, 64<<10)
			for {
				if _, err := c.Write(b); err != nil {
					return
				}
			}
		}()
		got := make([]byte, len(reply))
		if n, err := io.ReadFull(c, got); err != nil {
			t.Fatalf("Read() = %d bytes, %v, want %d bytes", n, err, len(reply))
		}
		_ = c.Close()
	}
}

// TestInboundStalledClient checks that a client that does not read the reply
// does not keep a connection that the sandbox reset.
func TestInboundStalledClient(t *testing.T) {
	it := newInboundTest(t, &Netgofer{maxActiveConns: 1})
	port, otherPort := freePort(t), freePort(t)
	it.serve(t, port, func(c net.Conn) {
		_, _ = c.Read(make([]byte, 1))
		_ = c.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
		b := make([]byte, 1<<20)
		for {
			if _, err := c.Write(b); err != nil {
				break
			}
		}
		// Close with a reset, because there is unread data.
		_ = c.Close()
	})
	it.serve(t, otherPort, func(c net.Conn) {
		_, _ = c.Write([]byte("x"))
		_ = c.Close()
	})
	it.send(t, listeners.Marshal([]listeners.Listener{{Port: port, IPv4: true}, {Port: otherPort, IPv4: true}}))
	if _, err := dial(t, it.addr, port).Write([]byte("request")); err != nil {
		t.Fatalf("Write(): %v", err)
	}
	// Wait until the first connection has the only slot.
	time.Sleep(100 * time.Millisecond)
	for deadline := time.Now().Add(inboundTestTimeout); ; time.Sleep(50 * time.Millisecond) {
		if got, err := io.ReadAll(dial(t, it.addr, otherPort)); err == nil && string(got) == "x" {
			return
		} else if time.Now().After(deadline) {
			t.Fatalf("ReadAll() = %q, %v, want %q", got, err, "x")
		}
	}
}

// proxyTest is one connection through inboundProxy.proxyTCP. The timeouts of the
// proxy and of the sandbox are short.
type proxyTest struct {
	client *net.TCPConn
	server *gonet.TCPConn
	// done is closed when the proxy does not use the connection anymore.
	done chan struct{}
}

const (
	proxyTestKeepAlive    = 100 * time.Millisecond
	proxyTestStallTimeout = time.Second
)

// newProxyTest connects a client to a server in the sandbox. hostSendBuffer and
// clientReceiveBuffer are the sizes of the buffers between proxy and client.
func newProxyTest(t *testing.T, hostSendBuffer, clientReceiveBuffer int) *proxyTest {
	t.Helper()
	st := newLoopbackStack(t)
	finWait2 := tcpip.TCPLingerTimeoutOption(100 * time.Millisecond)
	if err := st.SetTransportProtocolOption(tcp.ProtocolNumber, &finWait2); err != nil {
		t.Fatalf("SetTransportProtocolOption(): %v", err)
	}
	maxRTO := tcpip.TCPMaxRTOOption(500 * time.Millisecond)
	if err := st.SetTransportProtocolOption(tcp.ProtocolNumber, &maxRTO); err != nil {
		t.Fatalf("SetTransportProtocolOption(): %v", err)
	}
	timeWait := tcpip.TCPTimeWaitTimeoutOption(inboundTimeWait)
	if err := st.SetTransportProtocolOption(tcp.ProtocolNumber, &timeWait); err != nil {
		t.Fatalf("SetTransportProtocolOption(): %v", err)
	}
	dst := netip.AddrPortFrom(testClientAddr4, 80)
	l, err := gonet.ListenTCP(st, fullAddress(dst), ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("gonet.ListenTCP(): %v", err)
	}
	defer l.Close()
	hostListener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen(): %v", err)
	}
	defer hostListener.Close()
	client := dial(t, netip.MustParseAddr("127.0.0.1"), uint16(hostListener.Addr().(*net.TCPAddr).Port))
	if err := client.SetReadBuffer(clientReceiveBuffer); err != nil {
		t.Fatalf("SetReadBuffer(): %v", err)
	}
	_ = client.SetDeadline(time.Now().Add(4 * inboundTestTimeout))
	hostConn, err := hostListener.Accept()
	if err != nil {
		t.Fatalf("Accept(): %v", err)
	}
	if err := hostConn.(*net.TCPConn).SetWriteBuffer(hostSendBuffer); err != nil {
		t.Fatalf("SetWriteBuffer(): %v", err)
	}

	p := &inboundProxy{st: st, keepAlive: proxyTestKeepAlive, stallTimeout: proxyTestStallTimeout, rejectLog: log.Log()}
	pt := &proxyTest{client: client, done: make(chan struct{})}
	go func() {
		defer close(pt.done)
		p.proxyTCP(t.Context(), hostConn.(*net.TCPConn), netip.AddrPortFrom(testClientAddr4.Next(), 1234), dst)
	}()
	server, err := l.Accept()
	if err != nil {
		t.Fatalf("Accept(): %v", err)
	}
	pt.server = server.(*gonet.TCPConn)
	t.Cleanup(func() { _ = server.Close() })
	return pt
}

func (pt *proxyTest) waitDone(t *testing.T) {
	t.Helper()
	select {
	case <-pt.done:
	case <-time.After(2 * inboundTestTimeout):
		t.Fatal("the connection is still open")
	}
}

func (pt *proxyTest) wantOpen(t *testing.T) {
	t.Helper()
	select {
	case <-pt.done:
		t.Fatal("the connection ended")
	default:
	}
}

// TestInboundServerClosed checks that a connection ends after the server closed
// it, even if the client does nothing.
func TestInboundServerClosed(t *testing.T) {
	pt := newProxyTest(t, 64<<10, 64<<10)
	// A server that only closes for writing still receives data.
	if err := pt.server.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite(): %v", err)
	}
	time.Sleep(500 * time.Millisecond)
	if _, err := pt.client.Write([]byte("x")); err != nil {
		t.Fatalf("Write(): %v", err)
	}
	if _, err := io.ReadFull(pt.server, make([]byte, 1)); err != nil {
		t.Fatalf("Read(): %v", err)
	}
	_ = pt.server.Close()
	pt.waitDone(t)
}

// TestInboundServerClosedStalledClient checks that a connection ends after the
// server closed it, even if the client never reads the data.
func TestInboundServerClosedStalledClient(t *testing.T) {
	for _, tc := range []struct {
		name string
		// size is the number of bytes that the server sends.
		size int
		// clientCloses is true if the client closes for writing first.
		clientCloses bool
	}{
		{name: "data in proxy", size: 600 << 10},
		{name: "data in proxy, client closed for writing", size: 600 << 10, clientCloses: true},
		// The sandbox still has data, so the proxy does not see that the server
		// closed the connection.
		{name: "data in sandbox", size: 64 << 20},
		{name: "data in sandbox, client closed for writing", size: 64 << 20, clientCloses: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			pt := newProxyTest(t, 16<<10, 64<<10)
			if tc.clientCloses {
				if err := pt.client.CloseWrite(); err != nil {
					t.Fatalf("CloseWrite(): %v", err)
				}
				if _, err := io.ReadAll(pt.server); err != nil {
					t.Fatalf("ReadAll(): %v", err)
				}
			}
			_ = pt.server.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
			_, _ = pt.server.Write(make([]byte, tc.size))
			_ = pt.server.Close()
			pt.waitDone(t)
		})
	}
}

// TestInboundServerClosedSlowClient checks that a slow client gets all data after
// the server closed the connection and the sandbox forgot it.
func TestInboundServerClosedSlowClient(t *testing.T) {
	for _, tc := range []struct {
		name string
		// size is the number of bytes that the server sends.
		size           int
		hostSendBuffer int
		clientCloses   bool
		// delay is the time between two reads of the client.
		delay time.Duration
	}{
		{name: "data in proxy", size: 600 << 10, hostSendBuffer: 16 << 10, delay: 100 * time.Millisecond},
		{name: "data in proxy, client closed for writing", size: 600 << 10, hostSendBuffer: 16 << 10, clientCloses: true, delay: 100 * time.Millisecond},
		// Linux limits the buffer to net.core.wmem_max, which is 208 KiB by default.
		{name: "data in host socket", size: 200 << 10, hostSendBuffer: 1 << 20, delay: 50 * time.Millisecond},
		// The host socket takes no new data for longer than the stall timeout.
		{name: "data in proxy and host socket", size: 280 << 10, hostSendBuffer: 200 << 10, delay: 200 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			data := bytes.Repeat([]byte("0123456789abcdef"), tc.size/16)
			pt := newProxyTest(t, tc.hostSendBuffer, 64<<10)
			if tc.clientCloses {
				if err := pt.client.CloseWrite(); err != nil {
					t.Fatalf("CloseWrite(): %v", err)
				}
			}
			if _, err := pt.server.Write(data); err != nil {
				t.Fatalf("Write(): %v", err)
			}
			_ = pt.server.Close()
			if tc.hostSendBuffer > len(data) {
				pt.waitDone(t)
			}
			var got []byte
			buf := make([]byte, 32<<10)
			for {
				n, err := pt.client.Read(buf)
				got = append(got, buf[:n]...)
				if err == io.EOF {
					break
				}
				if err != nil {
					t.Fatalf("Read() after %d of %d bytes: %v", len(got), len(data), err)
				}
				time.Sleep(tc.delay)
			}
			if !bytes.Equal(got, data) {
				t.Errorf("got %d bytes, want the %d bytes that the server sent", len(got), len(data))
			}
			pt.waitDone(t)
		})
	}
}

// TestInboundServerOpenStalledClient checks that a connection does not end while
// the server has it open. The server decides how long it waits for a client.
func TestInboundServerOpenStalledClient(t *testing.T) {
	for _, serverCloses := range []bool{false, true} {
		t.Run(fmt.Sprintf("closed for writing=%t", serverCloses), func(t *testing.T) {
			t.Parallel()
			pt := newProxyTest(t, 16<<10, 64<<10)
			data := make([]byte, 600<<10)
			if _, err := pt.server.Write(data); err != nil {
				t.Fatalf("Write(): %v", err)
			}
			if serverCloses {
				if err := pt.server.CloseWrite(); err != nil {
					t.Fatalf("CloseWrite(): %v", err)
				}
			}
			time.Sleep(3 * proxyTestStallTimeout)
			pt.wantOpen(t)
			if n, err := io.ReadFull(pt.client, data); err != nil {
				t.Fatalf("Read() = %d, %v, want %d bytes", n, err, len(data))
			}
			if _, err := pt.client.Write([]byte("x")); err != nil {
				t.Fatalf("Write(): %v", err)
			}
			if _, err := io.ReadFull(pt.server, make([]byte, 1)); err != nil {
				t.Fatalf("Read(): %v", err)
			}
		})
	}
}

// TestInboundClientGone checks that a reset from the client ends the connection
// while the proxy waits for the sandbox in both directions.
func TestInboundClientGone(t *testing.T) {
	for _, halfClosed := range []bool{false, true} {
		t.Run(fmt.Sprintf("client closed for writing=%t", halfClosed), func(t *testing.T) {
			t.Parallel()
			pt := newProxyTest(t, 64<<10, 64<<10)
			if halfClosed {
				if err := pt.client.CloseWrite(); err != nil {
					t.Fatalf("CloseWrite(): %v", err)
				}
			} else {
				// The server does not read, so the proxy cannot take all data.
				_ = pt.client.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
				if _, err := pt.client.Write(make([]byte, 64<<20)); !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatalf("Write() = %v, want a timeout", err)
				}
			}
			time.Sleep(3 * proxyTestKeepAlive)
			pt.wantOpen(t)
			resetHostConn(pt.client)
			pt.waitDone(t)
			_ = pt.server.SetReadDeadline(time.Now().Add(inboundTestTimeout))
			if _, err := io.Copy(io.Discard, pt.server); !halfClosed && err == nil {
				t.Error("the server got EOF, want a reset")
			} else if errors.Is(err, os.ErrDeadlineExceeded) {
				t.Error("the server still has the connection")
			}
		})
	}
}

// TestInboundClientClosedEarly checks that a slow server gets all data from a
// client that closed the connection normally.
func TestInboundClientClosedEarly(t *testing.T) {
	pt := newProxyTest(t, 64<<10, 64<<10)
	if err := pt.server.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite(): %v", err)
	}
	if n, err := pt.client.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("Read() = %d, %v, want EOF", n, err)
	}
	// This fits into the buffers, but not all of it fits into the sandbox.
	_ = pt.client.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
	sent, _ := pt.client.Write(make([]byte, 64<<20))
	_ = pt.client.Close()
	time.Sleep(2 * proxyTestStallTimeout)
	pt.wantOpen(t)
	got, err := io.Copy(io.Discard, pt.server)
	if err != nil || got != int64(sent) {
		t.Errorf("the server got %d bytes, %v, want %d bytes", got, err, sent)
	}
	pt.waitDone(t)
}

// TestInboundUnsentLimit checks that accepted sockets inherit maxUnsentBytes.
func TestInboundSocketOptions(t *testing.T) {
	l, err := listenTCP(netip.MustParseAddrPort("127.0.0.1:0"))
	if err != nil {
		t.Fatalf("listenTCP(): %v", err)
	}
	defer l.Close()
	var addr netip.AddrPort
	if err := l.rc.Control(func(fd uintptr) {
		sa, err := unix.Getsockname(int(fd))
		if err != nil {
			t.Errorf("Getsockname(): %v", err)
			return
		}
		addr = fromSockaddr(sa)
	}); err != nil {
		t.Fatalf("Control(): %v", err)
	}
	dial(t, addr.Addr(), addr.Port())
	c, _, err := l.accept()
	if err != nil {
		t.Fatalf("accept(): %v", err)
	}
	defer c.Close()
	rc, err := c.SyscallConn()
	if err != nil {
		t.Fatalf("SyscallConn(): %v", err)
	}
	if err := rc.Control(func(fd uintptr) {
		for _, tc := range []struct {
			name       string
			level, opt int
			want       int
		}{
			{"TCP_NOTSENT_LOWAT", unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, maxUnsentBytes},
			{"SO_KEEPALIVE", unix.SOL_SOCKET, unix.SO_KEEPALIVE, 1},
			{"TCP_KEEPIDLE", unix.IPPROTO_TCP, unix.TCP_KEEPIDLE, 15},
			{"TCP_KEEPINTVL", unix.IPPROTO_TCP, unix.TCP_KEEPINTVL, 15},
			{"TCP_KEEPCNT", unix.IPPROTO_TCP, unix.TCP_KEEPCNT, 9},
		} {
			if got, err := unix.GetsockoptInt(int(fd), tc.level, tc.opt); err != nil || got != tc.want {
				t.Errorf("%s = %d, %v, want %d", tc.name, got, err, tc.want)
			}
		}
	}); err != nil {
		t.Fatalf("Control(): %v", err)
	}
}

// TestInboundLargeBuffers checks which connections get large buffers, and that
// other connections can use them later.
func TestInboundLargeBuffers(t *testing.T) {
	st := newLoopbackStack(t)
	dst := netip.AddrPortFrom(testClientAddr4, 80)
	l, err := gonet.ListenTCP(st, fullAddress(dst), ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("gonet.ListenTCP(): %v", err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				_, _ = io.Copy(io.Discard, c)
				_ = c.Close()
			}()
		}
	}()
	p := &inboundProxy{st: st, largeBuffers: make(chan struct{}, 1)}
	port := uint16(1000)
	connect := func() *sandboxTCPConn {
		t.Helper()
		port++
		c, err := p.dialSandboxTCP(t.Context(), netip.AddrPortFrom(testClientAddr4.Next(), port), dst)
		if err != nil {
			t.Fatalf("dialSandboxTCP(): %v", err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	transfer := func(c *sandboxTCPConn, n int) {
		t.Helper()
		if _, err := c.Write(make([]byte, n)); err != nil {
			t.Fatalf("Write(): %v", err)
		}
	}
	wantSize := func(c *sandboxTCPConn, wantSnd, wantRcv int64) {
		t.Helper()
		so := c.ep.SocketOptions()
		if snd, rcv := so.GetSendBufferSize(), so.GetReceiveBufferSize(); snd != wantSnd || rcv != wantRcv {
			t.Errorf("send buffer %d, receive buffer %d, want %d, %d", snd, rcv, wantSnd, wantRcv)
		}
	}
	first, second := connect(), connect()
	transfer(first, largeBufferThreshold-1)
	wantSize(first, smallBufferSize, smallBufferSize)
	transfer(first, 1)
	wantSize(first, largeSendBufferSize, largeReceiveBufferSize)
	transfer(second, 2*largeBufferThreshold)
	wantSize(second, smallBufferSize, smallBufferSize)

	first.releaseLargeBuffers()
	// A copy that still runs must not take the buffers again.
	transfer(first, 1)
	if n := len(p.largeBuffers); n != 0 {
		t.Errorf("%d connections have large buffers, want 0", n)
	}
	transfer(second, 1)
	wantSize(second, largeSendBufferSize, largeReceiveBufferSize)
	second.releaseLargeBuffers()
	second.releaseLargeBuffers()
	if n := len(p.largeBuffers); n != 0 {
		t.Errorf("%d connections have large buffers, want 0", n)
	}
}

// TestCopyStreamBufferLimit checks that a stream does not wait for a large buffer,
// and that it returns the buffer that it used.
func TestCopyStreamBufferLimit(t *testing.T) {
	data := bytes.Repeat([]byte("0123456789abcdef"), 1<<20/16)
	for _, used := range []int{0, maxLargeCopyBufs} {
		for range used {
			largeCopyBufs <- struct{}{}
		}
		var got bytes.Buffer
		// Hide the methods that would let the buffer do the copy.
		if err := copyStream(struct{ io.Writer }{&got}, struct{ io.Reader }{bytes.NewReader(data)}); err != nil {
			t.Errorf("copyStream(): %v", err)
		}
		if !bytes.Equal(got.Bytes(), data) {
			t.Errorf("copyStream() with %d buffers in use copied wrong data", used)
		}
		if n := len(largeCopyBufs); n != used {
			t.Errorf("%d large buffers in use after copyStream(), want %d", n, used)
		}
		for range used {
			<-largeCopyBufs
		}
	}
}

func newLoopbackStack(t *testing.T) *stack.Stack {
	t.Helper()
	st := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	t.Cleanup(st.Destroy)
	if err := st.CreateNIC(defaultNICID, loopback.New()); err != nil {
		t.Fatalf("CreateNIC(): %v", err)
	}
	for _, a := range []netip.Addr{testClientAddr4, testClientAddr4.Next()} {
		if err := st.AddProtocolAddress(defaultNICID, tcpip.ProtocolAddress{
			Protocol:          ipv4.ProtocolNumber,
			AddressWithPrefix: netip.PrefixFrom(a, 24),
		}, stack.AddressProperties{}); err != nil {
			t.Fatalf("AddProtocolAddress(): %v", err)
		}
	}
	st.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: defaultNICID}})
	return st
}

// TestInboundWithSeccomp runs netgofer in another process, because the filters
// cannot be removed.
func TestInboundWithSeccomp(t *testing.T) {
	if os.Getenv("NETGOFER_INBOUND_CHILD") == "1" {
		n := &Netgofer{udsFD: 3, listenersFD: 4, mtu: DefaultMTU, inboundKeepAlive: proxyTestKeepAlive / 10}
		os.Exit(int(n.runProxyMode(&config.Config{RXChecksumOffload: true})))
	}
	var parent, child [2]int
	for i := range parent {
		fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatalf("unix.Socketpair(): %v", err)
		}
		parent[i], child[i] = fds[0], fds[1]
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestInboundWithSeccomp$")
	cmd.Env = append(os.Environ(), "NETGOFER_INBOUND_CHILD=1")
	cmd.ExtraFiles = []*os.File{os.NewFile(uintptr(child[0]), "uds"), os.NewFile(uintptr(child[1]), "listeners")}
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	if err := cmd.Start(); err != nil {
		t.Fatalf("Start(): %v", err)
	}
	for _, f := range cmd.ExtraFiles {
		_ = f.Close()
	}
	st := newTestClientStack(t, parent[0])
	defer func() {
		_ = unix.Close(parent[1])
		st.Destroy()
		_ = unix.Close(parent[0])
		timer := time.AfterFunc(inboundTestTimeout, func() { _ = cmd.Process.Kill() })
		defer timer.Stop()
		if err := cmd.Wait(); err != nil {
			t.Errorf("netgofer: %v\n%s", err, output.String())
		}
	}()

	it := setupInboundTest(t, st, parent[1])
	tcpPort, closedPort := freePort(t), freePort(t)
	it.serve(t, tcpPort, func(c net.Conn) {
		_, _ = io.Copy(c, c)
		_ = c.Close()
	})
	it.send(t, listeners.Marshal([]listeners.Listener{
		{Port: tcpPort, IPv4: true, IPv6: true},
		{Port: closedPort, IPv4: true, IPv6: true},
	}))
	check := func(addr netip.Addr) {
		t.Helper()
		c := dial(t, addr, tcpPort)
		_, _ = c.Write([]byte("x"))
		_ = c.CloseWrite()
		if got, err := io.ReadAll(c); err != nil || string(got) != "x" {
			t.Errorf("%v: ReadAll() = %q, %v, want %q", addr, got, err, "x")
		}
		wantReset(t, dial(t, addr, closedPort))

		// Let clientMonitor run while the connection is open and after a reset.
		c = dial(t, addr, tcpPort)
		time.Sleep(proxyTestKeepAlive)
		if _, err := c.Write([]byte("x")); err != nil {
			t.Errorf("%v: Write(): %v", addr, err)
		}
		if _, err := io.ReadFull(c, make([]byte, 1)); err != nil {
			t.Errorf("%v: Read(): %v", addr, err)
		}
		resetHostConn(c)
		time.Sleep(proxyTestKeepAlive)
	}
	check(it.addr)
	if !it.addr6.IsValid() {
		return
	}
	check(it.addr6)
	dialFromLinkLocal(t, netip.AddrPortFrom(it.addr6, tcpPort))
	check(it.addr6)
}

// dialFromLinkLocal connects from an IPv6 link-local address, if the host has
// one.
func dialFromLinkLocal(t *testing.T, dst netip.AddrPort) {
	t.Helper()
	ifs, err := net.Interfaces()
	if err != nil {
		t.Fatalf("net.Interfaces(): %v", err)
	}
	for _, i := range ifs {
		addrs, err := i.Addrs()
		if err != nil {
			t.Fatalf("Addrs(): %v", err)
		}
		for _, a := range addrs {
			p, err := netip.ParsePrefix(a.String())
			if err != nil || !p.Addr().Is6() || !p.Addr().IsLinkLocalUnicast() {
				continue
			}
			ip := net.IP(p.Addr().AsSlice())
			d := net.Dialer{Timeout: time.Second, LocalAddr: &net.TCPAddr{IP: ip, Zone: i.Name}}
			if c, err := d.Dial("tcp6", dst.String()); err == nil {
				_ = c.SetReadDeadline(time.Now().Add(inboundTestTimeout))
				wantReset(t, c)
				_ = c.Close()
			}
			t.Logf("Connected from %v on %s", p.Addr(), i.Name)
			return
		}
	}
}

// TestInboundOneClientPort checks that a client can use one port for
// connections to several ports.
func TestInboundOneClientPort(t *testing.T) {
	it := newInboundTest(t, &Netgofer{})
	ports := []uint16{freePort(t), freePort(t)}
	var ls []listeners.Listener
	for _, port := range ports {
		it.serve(t, port, func(c net.Conn) { _, _ = io.Copy(c, c) })
		ls = append(ls, listeners.Listener{Port: port, IPv4: true})
	}
	it.send(t, listeners.Marshal(ls))
	local := net.TCPAddrFromAddrPort(netip.AddrPortFrom(it.addr, freePort(t)))
	for _, port := range ports {
		dial(t, it.addr, port)
		d := net.Dialer{LocalAddr: local, Control: func(_, _ string, c syscall.RawConn) error {
			return c.Control(func(fd uintptr) {
				_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
			})
		}}
		c, err := d.Dial("tcp4", netip.AddrPortFrom(it.addr, port).String())
		if err != nil {
			t.Fatalf("Dial(): %v", err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(inboundTestTimeout))
		_, _ = c.Write([]byte("x"))
		if _, err := io.ReadFull(c, make([]byte, 1)); err != nil {
			t.Errorf("Read() from port %d: %v", port, err)
		}
	}
}

func TestInboundHostAddrs(t *testing.T) {
	v4, v6 := netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("fd00::1")
	p := &inboundProxy{addrs: []netip.Addr{v4, v6}}
	for _, tc := range []struct {
		name string
		l    listeners.Listener
		want []hostAddr
	}{
		{"TCP on all addresses", listeners.Listener{Port: 1, IPv4: true, IPv6: true}, []hostAddr{
			{AddrPort: netip.AddrPortFrom(v4, 1)},
			{AddrPort: netip.AddrPortFrom(v6, 1)},
		}},
		{"UDP", listeners.Listener{UDP: true, Port: 1, IPv4: true, IPv6: true}, nil},
		{"one address", listeners.Listener{Port: 1, IPv4: true, Addr: v4}, []hostAddr{
			{AddrPort: netip.AddrPortFrom(v4, 1)},
		}},
		{"IPv4 loopback", listeners.Listener{Port: 1, IPv4: true, Addr: netip.MustParseAddr("127.0.0.2")}, nil},
		{"IPv6 loopback", listeners.Listener{Port: 1, IPv6: true, Addr: netip.IPv6Loopback()}, nil},
		{"address of another host", listeners.Listener{Port: 1, IPv4: true, Addr: netip.MustParseAddr("10.0.0.2")}, nil},
	} {
		got := p.hostAddrs([]listeners.Listener{tc.l})
		if len(got) != len(tc.want) {
			t.Errorf("%s: hostAddrs() = %v, want %v", tc.name, got, tc.want)
			continue
		}
		for _, a := range tc.want {
			if _, ok := got[a]; !ok {
				t.Errorf("%s: hostAddrs() = %v, want %v", tc.name, got, tc.want)
			}
		}
	}
}
