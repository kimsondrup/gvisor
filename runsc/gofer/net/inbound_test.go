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
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/bpf"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/seccomp"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/loopback"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/runsc/boot/listeners"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/gofer/net/egressfilter"
)

const inboundTestTimeout = 5 * time.Second

const (
	// testNetworkEnv is "new" if the process has a new network namespace, and
	// "ready" if enterTestNetwork has also set up the interface there. It is
	// "none" if the system does not allow that. Child processes of the tests get
	// "ready" or "none".
	testNetworkEnv = "NETGOFER_TEST_NETWORK"

	// noTestNetworkExitCode is the exit code of a process that could not set up
	// its new network namespace.
	noTestNetworkExitCode = 100
)

// testLinkLocalAddr4 is an IPv4 link-local address of the test network. Istio
// ambient mode replaces the source address of health probes with this one.
const testLinkLocalAddr4 = "169.254.7.127"

// testHairpinAddr6 is the address of a client with the first IPv6 address of the
// pod.
const testHairpinAddr6 = "fd69:254:77::1"

// testHairpinAddr4 is a hairpin address that replaces no address of the pod.
const testHairpinAddr4 = "169.254.77.200"

// enterTestNetwork makes the tests independent of the addresses of the host. It
// runs the process again in a new network namespace, and gives the loopback
// interface two external IPv4 addresses, an external IPv6 address, and a
// link-local address of each version there. If the system does not allow this,
// the tests that need these addresses are skipped.
func enterTestNetwork() error {
	switch os.Getenv(testNetworkEnv) {
	case "ready", "none":
		return nil
	case "":
		cmd := exec.Command("/proc/self/exe", os.Args[1:]...)
		cmd.Env = append(os.Environ(), testNetworkEnv+"=new")
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Cloneflags:  unix.CLONE_NEWUSER | unix.CLONE_NEWNET,
			UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
			GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
			Pdeathsig:   unix.SIGKILL,
		}
		// The child must not outlive the thread that starts it.
		runtime.LockOSThread()
		err := cmd.Run()
		if exitErr := (*exec.ExitError)(nil); err != nil && !errors.As(err, &exitErr) {
			fmt.Fprintf(os.Stderr, "No new network namespace: %v\n", err)
			runtime.UnlockOSThread()
			return os.Setenv(testNetworkEnv, "none")
		}
		if code := cmd.ProcessState.ExitCode(); code != noTestNetworkExitCode {
			os.Exit(code)
		}
		runtime.UnlockOSThread()
		return os.Setenv(testNetworkEnv, "none")
	}

	if err := setUpTestNetwork(); err != nil {
		fmt.Fprintf(os.Stderr, "Setting up the test network: %v\n", err)
		os.Exit(noTestNetworkExitCode)
	}
	return os.Setenv(testNetworkEnv, "ready")
}

// setUpTestNetwork adds the test addresses to the loopback interface.
func setUpTestNetwork() error {
	lo, err := netlink.LinkByName("lo")
	if err != nil {
		return fmt.Errorf("getting the loopback interface: %w", err)
	}
	if err := netlink.LinkSetUp(lo); err != nil {
		return fmt.Errorf("enabling the loopback interface: %w", err)
	}
	for _, a := range []string{"192.0.2.1/32", "192.0.2.2/32", "2001:db8:1::1/128", testLinkLocalAddr4 + "/32", "fe80::1/128"} {
		addr, err := netlink.ParseAddr(a)
		if err != nil {
			return fmt.Errorf("parsing %s: %w", a, err)
		}
		if err := netlink.AddrAdd(lo, addr); err != nil {
			return fmt.Errorf("adding %s: %w", a, err)
		}
	}
	return nil
}

// inboundTest is a sandbox stack that has the addresses of the host, like a
// sandbox that shares the addresses of its pod.
type inboundTest struct {
	st *stack.Stack
	// addr is an IPv4 address of the host. addr6 is an IPv6 address of the host.
	addr  netip.Addr
	addr6 netip.Addr
	fd    int
}

// hostTestAddrs returns the addresses of the host that are not link-local. It
// skips the test if there is no test network.
func hostTestAddrs(t *testing.T) []netip.Addr {
	t.Helper()
	if os.Getenv(testNetworkEnv) == "none" {
		t.Skip("This test needs a new network namespace")
	}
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
	if !it.addr.IsValid() || !it.addr6.IsValid() {
		t.Fatal("the host does not have an external IPv4 and IPv6 address")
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
	if n.inboundAddrs == "" {
		n.inboundAddrs = allTestAddrs(t)
	}
	return setupInboundTest(t, startInProcessProxy(t, n), fds[1])
}

// allTestAddrs returns a value of --inbound-addrs with all addresses of the host
// that are not loopback addresses.
func allTestAddrs(t *testing.T) string {
	t.Helper()
	ifAddrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatalf("net.InterfaceAddrs(): %v", err)
	}
	var addrs []string
	for _, a := range ifAddrs {
		if ip := a.(*net.IPNet).IP; !ip.IsLoopback() {
			addrs = append(addrs, ip.String())
		}
	}
	return strings.Join(addrs, ",")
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

// dialFrom connects from src, which can have connections to other addresses.
func dialFrom(t *testing.T, src, dst netip.AddrPort) *net.TCPConn {
	t.Helper()
	d := net.Dialer{Timeout: inboundTestTimeout, LocalAddr: net.TCPAddrFromAddrPort(src), Control: reuseAddressControl}
	c, err := d.Dial("tcp4", dst.String())
	if err != nil {
		t.Fatalf("Dial() from %v: %v", src, err)
	}
	_ = c.SetDeadline(time.Now().Add(inboundTestTimeout))
	t.Cleanup(func() { _ = c.Close() })
	return c.(*net.TCPConn)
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
		testInboundTCP(t, it, it.addr, "169.254.77.1")
	})
	t.Run("IPv6", func(t *testing.T) {
		it := newInboundTest(t, &Netgofer{})
		testInboundTCP(t, it, it.addr6, testHairpinAddr6)
	})
}

func testInboundTCP(t *testing.T, it *inboundTest, addr netip.Addr, wantPeer string) {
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
	if got := <-peers; got != wantPeer {
		t.Errorf("sandbox sees client %s, want %s", got, wantPeer)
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

// TestInboundConnsEnded checks that connections that ended do not count for the
// limits.
func TestInboundConnsEnded(t *testing.T) {
	// The last 2 connections are only for ports that have fewer.
	it := newInboundTest(t, &Netgofer{maxActiveConns: 16})
	busyPort, port := freePort(t), freePort(t)
	for _, p := range []uint16{busyPort, port} {
		it.serve(t, p, func(c net.Conn) {
			_, _ = io.Copy(c, c)
			_ = c.Close()
		})
	}
	it.send(t, listeners.Marshal([]listeners.Listener{{Port: busyPort, IPv4: true}, {Port: port, IPv4: true}}))
	echo := func(c net.Conn) error {
		if _, err := c.Write([]byte("x")); err != nil {
			return err
		}
		_, err := io.ReadFull(c, make([]byte, 1))
		return err
	}
	for range 5 {
		c := dial(t, it.addr, port)
		if err := echo(c); err != nil {
			t.Fatalf("a connection that ends: %v", err)
		}
		_ = c.CloseWrite()
		if _, err := io.ReadAll(c); err != nil {
			t.Fatalf("ReadAll(): %v", err)
		}
	}
	for i := range 14 {
		for deadline := time.Now().Add(inboundTestTimeout); ; {
			err := echo(dial(t, it.addr, busyPort))
			if err == nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("connection %d to the busy port: %v", i, err)
			}
		}
	}
	for deadline := time.Now().Add(inboundTestTimeout); ; {
		err := echo(dial(t, it.addr, port))
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("connection to the other port: %v", err)
		}
	}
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
// TestConnLimiterManyPorts checks that a port can have a connection after clients
// filled all other ports.
func TestConnLimiterManyPorts(t *testing.T) {
	for _, tc := range []struct {
		max, ports int
	}{
		{max: 16, ports: 8},
		{max: 256, ports: 12},
		{max: 4096, ports: 1024},
	} {
		l := newConnLimiter(tc.max)
		ports := make(map[uint16]struct{})
		for port := range uint16(tc.ports) {
			ports[port] = struct{}{}
		}
		l.setPorts(ports)
		for port := range uint16(tc.ports) {
			if !l.acquire(port) {
				t.Errorf("limit %d: port %d of %d cannot have a connection", tc.max, port, tc.ports)
			}
			for l.acquire(port) {
			}
		}
	}

	// Many ports must not make the limit of one port much smaller.
	l := newConnLimiter(16)
	ports := make(map[uint16]struct{})
	for port := range uint16(1024) {
		ports[port] = struct{}{}
	}
	l.setPorts(ports)
	n := 0
	for l.acquire(1) {
		n++
	}
	if n != 8 {
		t.Errorf("one of many ports can have %d connections, want 8", n)
	}
}

// TestInboundIdlePort checks that clients that fill many ports do not make another
// port unreachable.
func TestInboundIdlePort(t *testing.T) {
	const maxConns = 16
	it := newInboundTest(t, &Netgofer{maxActiveConns: maxConns})
	var ls []listeners.Listener
	for range 6 {
		port := freePort(t)
		it.serve(t, port, func(c net.Conn) { _, _ = io.Copy(c, c) })
		ls = append(ls, listeners.Listener{Port: port, IPv4: true})
	}
	it.send(t, listeners.Marshal(ls))
	for i, l := range ls {
		open := 0
		for range maxConns {
			c := dial(t, it.addr, l.Port)
			_, _ = c.Write([]byte("x"))
			if _, err := io.ReadFull(c, make([]byte, 1)); err != nil {
				break
			}
			open++
		}
		if open == 0 {
			t.Errorf("port %d of %d has no connection", i+1, len(ls))
		}
	}
}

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

// TestInboundPollerError checks that netgofer notices if the poller cannot watch a
// host socket or the listeners socket. Nothing else would show that the socket is
// dead.
func TestInboundPollerError(t *testing.T) {
	if os.Getenv("NETGOFER_POLLER_CHILD") == "1" {
		// Fail like with too many watches (fs.epoll.max_user_watches).
		if err := seccomp.SetFilter([]bpf.Instruction{
			bpf.Stmt(bpf.Ld|bpf.Abs|bpf.W, 0), // Syscall number.
			bpf.Jump(bpf.Jmp|bpf.Jeq|bpf.K, unix.SYS_EPOLL_CTL, 0, 1),
			bpf.Stmt(bpf.Ret|bpf.K, unix.SECCOMP_RET_ERRNO|uint32(unix.ENOSPC)),
			bpf.Stmt(bpf.Ret|bpf.K, unix.SECCOMP_RET_ALLOW),
		}); err != nil {
			t.Fatalf("SetFilter(): %v", err)
		}
		if l, err := listenTCP(netip.MustParseAddrPort("127.0.0.1:0")); err == nil {
			_ = l.Close()
			t.Error("listenTCP() succeeded")
		}
		fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatalf("unix.Socketpair(): %v", err)
		}
		if _, err := newInboundProxy(newLoopbackStack(t), fds[0], nil, 1); err == nil {
			t.Error("newInboundProxy() succeeded")
		}
		return
	}
	// The filter cannot be removed.
	cmd := exec.Command(os.Args[0], "-test.run=^TestInboundPollerError$")
	cmd.Env = append(os.Environ(), "NETGOFER_POLLER_CHILD=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("child process: %v\n%s", err, out)
	}
}

// TestInboundListenerFails checks that netgofer listens again after a host socket
// stopped listening.
func TestInboundListenerFails(t *testing.T) {
	it := newInboundTest(t, &Netgofer{})
	port := freePort(t)
	it.serve(t, port, func(c net.Conn) {
		_, _ = c.Write([]byte("x"))
		_ = c.Close()
	})
	it.send(t, tcpListener(port))
	_ = dial(t, it.addr, port).Close()

	// netgofer runs in this process, so this finds its socket.
	found := false
	for fd := range 1024 {
		if v, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ACCEPTCONN); err != nil || v == 0 {
			continue
		}
		if sa, err := unix.Getsockname(fd); err != nil || fromSockaddr(sa) != netip.AddrPortFrom(it.addr, port) {
			continue
		}
		found = true
		if err := unix.Shutdown(fd, unix.SHUT_RD); err != nil {
			t.Fatalf("Shutdown(): %v", err)
		}
	}
	if !found {
		t.Fatal("no host socket found")
	}
	if got, err := io.ReadAll(dial(t, it.addr, port)); err != nil || string(got) != "x" {
		t.Errorf("ReadAll() = %q, %v, want %q", got, err, "x")
	}
}

// TestInboundNoFDs checks that a client is reset if there is no FD left to handle
// its connection.
func TestInboundNoFDs(t *testing.T) {
	l, err := listenTCP(netip.MustParseAddrPort("127.0.0.1:0"))
	if err != nil {
		t.Fatalf("listenTCP(): %v", err)
	}
	defer l.Close()
	addr := localAddr(t, l.hostSocket)
	c := dial(t, addr.Addr(), addr.Port())

	// Only accept4 gets an FD. This is the lowest free one.
	var limit unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &limit); err != nil {
		t.Fatalf("Getrlimit(): %v", err)
	}
	fd, err := unix.Dup(0)
	if err != nil {
		t.Fatalf("Dup(): %v", err)
	}
	_ = unix.Close(fd)
	if err := unix.Setrlimit(unix.RLIMIT_NOFILE, &unix.Rlimit{Cur: uint64(fd) + 1, Max: limit.Max}); err != nil {
		t.Fatalf("Setrlimit(): %v", err)
	}
	accepted, _, err := l.accept()
	if err := unix.Setrlimit(unix.RLIMIT_NOFILE, &limit); err != nil {
		t.Fatalf("Setrlimit(): %v", err)
	}
	if err == nil {
		_ = accepted.Close()
		t.Fatal("accept() succeeded without a free FD")
	}
	wantReset(t, c)
}

// localAddr returns the address that s is bound to.
func localAddr(t *testing.T, s *hostSocket) netip.AddrPort {
	t.Helper()
	var addr netip.AddrPort
	if err := s.rc.Control(func(fd uintptr) {
		sa, err := unix.Getsockname(int(fd))
		if err != nil {
			t.Fatalf("Getsockname(): %v", err)
		}
		addr = fromSockaddr(sa)
	}); err != nil {
		t.Fatalf("Control(): %v", err)
	}
	return addr
}

// TestInboundListenOnOutboundPort checks that the sandbox can listen on a port that
// an outbound connection of netgofer uses.
func TestInboundListenOnOutboundPort(t *testing.T) {
	it, peerAddr := newInboundPeerTest(t)
	l, err := net.Listen("tcp4", netip.AddrPortFrom(peerAddr, 0).String())
	if err != nil {
		t.Fatalf("net.Listen(): %v", err)
	}
	defer l.Close()
	ctx, cancel := context.WithTimeout(t.Context(), inboundTestTimeout)
	defer cancel()
	client, err := gonet.DialContextTCP(ctx, it.st, fullAddress(l.Addr().(*net.TCPAddr).AddrPort()), ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("gonet.DialContextTCP(): %v", err)
	}
	defer client.Close()
	server, err := l.Accept()
	if err != nil {
		t.Fatalf("Accept(): %v", err)
	}
	defer server.Close()
	hostListener, err := listenTCP(server.RemoteAddr().(*net.TCPAddr).AddrPort())
	if err != nil {
		t.Fatalf("listenTCP(): %v", err)
	}
	_ = hostListener.Close()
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
	it := newInboundTest(t, &Netgofer{egressFilter: filter, inboundAddrs: addr.String()})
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
		t.Fatal("the host has only one external IPv4 address")
	}
	return addrs[0], addrs[1]
}

// TestInboundSecondAddr checks that the pod can use all its addresses to connect
// to itself, also with the same client port at the same time.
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
	it.serve(t, port, func(c net.Conn) { _, _ = io.WriteString(c, c.RemoteAddr().String()) })
	it.send(t, tcpListener(port))
	dial(t, addr, port)
	clientPort := freePort(t)
	for _, tc := range []struct {
		client netip.Addr
		// want is the client in the sandbox. A sandbox drops packets from its own
		// addresses.
		want string
	}{
		{client: addr, want: "169.254.77.1"},
		{client: other, want: "169.254.77.2"},
	} {
		c := dialFrom(t, netip.AddrPortFrom(tc.client, clientPort), netip.AddrPortFrom(addr, port))
		want := fmt.Sprintf("%s:%d", tc.want, clientPort)
		got := make([]byte, len(want))
		if _, err := io.ReadFull(c, got); err != nil || string(got) != want {
			t.Errorf("client %v: Read() = %q, %v, want %q", tc.client, got, err, want)
		}
	}
}

// TestHairpinAddrs checks that each address of the pod gets its own hairpin
// address, as long as there are any.
func TestHairpinAddrs(t *testing.T) {
	const max4 = 255
	var addrs []netip.Addr
	a4, a6 := netip.MustParseAddr("10.0.0.0"), netip.MustParseAddr("fd00::")
	for range max4 + 10 {
		a4, a6 = a4.Next(), a6.Next()
		addrs = append(addrs, a4, a6)
	}
	hairpins := hairpinAddrs(addrs)
	used := make(map[netip.Addr]struct{})
	for i, a := range addrs {
		h, ok := hairpins[a]
		if want := a.Is6() || i/2 < max4; ok != want {
			t.Errorf("%v has a hairpin address: %t, want %t", a, ok, want)
		}
		if !ok {
			continue
		}
		if !isHairpin(h) || h.Is4() != a.Is4() {
			t.Errorf("%v has the hairpin address %v", a, h)
		}
		if _, ok := used[h]; ok {
			t.Errorf("%v and another address have the hairpin address %v", a, h)
		}
		used[h] = struct{}{}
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

// TestInboundServerReset checks that a client sees that the server reset the
// connection, and not a normal end.
func TestInboundServerReset(t *testing.T) {
	for _, tc := range []struct {
		name string
		// sending is true if the client still sends data at the time of the reset.
		sending bool
	}{
		{name: "idle client"},
		{name: "sending client", sending: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for range 10 {
				pt := newProxyTest(t, 64<<10, 64<<10)
				size := 2
				if tc.sending {
					// This is more than all buffers can take.
					size = 32 << 20
					_ = pt.client.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
				}
				_, _ = pt.client.Write(make([]byte, size))
				if _, err := io.ReadFull(pt.server, make([]byte, 1)); err != nil {
					t.Fatalf("Read(): %v", err)
				}
				// The server did not read everything, so this is a reset.
				_ = pt.server.Close()
				wantReset(t, pt.client)
				pt.waitDone(t)
			}
		})
	}
}

// TestInboundClientPortReuse checks that a client can use its port again before
// the previous connection to the sandbox is completely closed.
func TestInboundClientPortReuse(t *testing.T) {
	st := newLoopbackStack(t)
	p := &inboundProxy{st: st}
	src, dst := netip.AddrPortFrom(testClientAddr4.Next(), 1234), netip.AddrPortFrom(testClientAddr4, 80)
	l, err := gonet.ListenTCP(st, fullAddress(dst), ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("gonet.ListenTCP(): %v", err)
	}
	defer l.Close()
	ctx, cancel := context.WithTimeout(t.Context(), inboundTestTimeout)
	defer cancel()
	first, err := p.dialSandboxTCP(ctx, connTuple{src: src, dst: dst})
	if err != nil {
		t.Fatalf("dialSandboxTCP(): %v", err)
	}
	time.AfterFunc(50*time.Millisecond, first.ep.Abort)
	second, err := p.dialSandboxTCP(ctx, connTuple{src: src, dst: dst})
	if err != nil {
		t.Fatalf("dialSandboxTCP() for the second connection: %v", err)
	}
	_ = second.Close()
}

// TestInboundClientResetPortReuse checks that a client can reset a connection and
// use its port again at once, also if netgofer waits for the sandbox.
func TestInboundClientResetPortReuse(t *testing.T) {
	for _, tc := range []struct {
		name string
		// reset ends the first connection with a reset.
		reset func(client *net.TCPConn, server net.Conn)
	}{
		{name: "after half-close", reset: func(client *net.TCPConn, _ net.Conn) {
			_ = client.CloseWrite()
			time.Sleep(50 * time.Millisecond)
			resetHostConn(client)
		}},
		{name: "by data after close", reset: func(client *net.TCPConn, server net.Conn) {
			_ = client.Close()
			time.Sleep(50 * time.Millisecond)
			_, _ = server.Write([]byte("x"))
			time.Sleep(50 * time.Millisecond)
		}},
		{name: "with unread data", reset: func(client *net.TCPConn, _ net.Conn) {
			_ = client.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
			_, _ = client.Write(make([]byte, 64<<20))
			resetHostConn(client)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			it := newInboundTest(t, &Netgofer{})
			port := freePort(t)
			servers := make(chan net.Conn, 2)
			it.serve(t, port, func(c net.Conn) { servers <- c })
			it.send(t, tcpListener(port))
			// This waits until netgofer listens.
			_ = dial(t, it.addr, port).Close()
			_ = (<-servers).Close()
			src, dst := netip.AddrPortFrom(it.addr, freePort(t)), netip.AddrPortFrom(it.addr, port)
			client := dialFrom(t, src, dst)
			server := <-servers
			defer server.Close()
			tc.reset(client, server)
			client = dialFrom(t, src, dst)
			select {
			case server := <-servers:
				_ = server.Close()
			case <-time.After(inboundTestTimeout):
				t.Fatal("the sandbox did not get the second connection")
			}
			if n, err := client.Read(make([]byte, 1)); err != io.EOF {
				t.Errorf("Read() = %d, %v, want EOF", n, err)
			}
		})
	}
}

// addHairpinTestAddrs gives the test network addresses that only the sandbox can
// use. netgofer must be running already, so that they are not addresses of the
// sandbox.
func addHairpinTestAddrs(t *testing.T) {
	t.Helper()
	lo, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatalf("LinkByName(): %v", err)
	}
	for _, a := range []string{testHairpinAddr4, testHairpinAddr6} {
		addr := &netlink.Addr{IPNet: netlink.NewIPNet(net.ParseIP(a))}
		if err := netlink.AddrAdd(lo, addr); err != nil {
			t.Fatalf("AddrAdd(%s): %v", a, err)
		}
		t.Cleanup(func() {
			if err := netlink.AddrDel(lo, addr); err != nil {
				t.Errorf("AddrDel(%s): %v", a, err)
			}
		})
	}
}

// TestInboundTCPSpecialClientAddrs checks clients with addresses that mean
// something else in the sandbox.
func TestInboundTCPSpecialClientAddrs(t *testing.T) {
	it := newInboundTest(t, &Netgofer{})
	addHairpinTestAddrs(t)
	port := freePort(t)
	it.serve(t, port, func(c net.Conn) {
		_, _ = io.WriteString(c, "x")
		_ = c.Close()
	})
	it.send(t, listeners.Marshal([]listeners.Listener{{Port: port, IPv4: true, IPv6: true}}))
	dial(t, it.addr, port)
	dial(t, it.addr6, port)
	for _, tc := range []struct {
		client    string
		dst       netip.Addr
		wantReset bool
	}{
		{client: testLinkLocalAddr4, dst: it.addr},
		{client: "127.0.0.1", dst: it.addr, wantReset: true},
		{client: testHairpinAddr4, dst: it.addr, wantReset: true},
		{client: testHairpinAddr6, dst: it.addr6, wantReset: true},
	} {
		t.Run(tc.client, func(t *testing.T) {
			d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(tc.client)}}
			c, err := d.Dial("tcp", netip.AddrPortFrom(tc.dst, port).String())
			if err == nil {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(inboundTestTimeout))
				_, err = io.ReadFull(c, make([]byte, 1))
			}
			if tc.wantReset != errors.Is(err, syscall.ECONNRESET) || (!tc.wantReset && err != nil) {
				t.Errorf("connection error: %v, want reset: %t", err, tc.wantReset)
			}
		})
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
	p      *inboundProxy
	client *net.TCPConn
	server *gonet.TCPConn
	// stop makes the proxy stop, like netgofer does if the sandbox exits.
	stop context.CancelFunc
	// done is closed when the proxy does not use the connection anymore.
	done chan struct{}
}

const (
	proxyTestKeepAlive    = 100 * time.Millisecond
	proxyTestStallTimeout = time.Second
	proxyTestServerBuffer = 32 << 10
)

// newProxyTest connects a client to a server in the sandbox. hostSendBuffer and
// clientReceiveBuffer are the sizes of the buffers between proxy and client.
func newProxyTest(t *testing.T, hostSendBuffer, clientReceiveBuffer int) *proxyTest {
	t.Helper()
	return newProxyTestWithLink(t, loopback.New(), hostSendBuffer, clientReceiveBuffer)
}

// newProxyTestWithLink is like newProxyTest, but uses link between the proxy and
// the server.
func newProxyTestWithLink(t *testing.T, link stack.LinkEndpoint, hostSendBuffer, clientReceiveBuffer int) *proxyTest {
	t.Helper()
	st := newLinkStack(t, link)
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
	// The server has a small receive buffer, so data stays in the proxy.
	moderate := tcpip.TCPModerateReceiveBufferOption(false)
	if err := st.SetTransportProtocolOption(tcp.ProtocolNumber, &moderate); err != nil {
		t.Fatalf("SetTransportProtocolOption(): %v", err)
	}
	var rcvBuf tcpip.TCPReceiveBufferSizeRangeOption
	if err := st.TransportProtocolOption(tcp.ProtocolNumber, &rcvBuf); err != nil {
		t.Fatalf("TransportProtocolOption(): %v", err)
	}
	small := tcpip.TCPReceiveBufferSizeRangeOption{Min: rcvBuf.Min, Default: proxyTestServerBuffer, Max: proxyTestServerBuffer}
	if err := st.SetTransportProtocolOption(tcp.ProtocolNumber, &small); err != nil {
		t.Fatalf("SetTransportProtocolOption(): %v", err)
	}
	dst := netip.AddrPortFrom(testClientAddr4, 80)
	l, err := gonet.ListenTCP(st, fullAddress(dst), ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("gonet.ListenTCP(): %v", err)
	}
	defer l.Close()
	if err := st.SetTransportProtocolOption(tcp.ProtocolNumber, &rcvBuf); err != nil {
		t.Fatalf("SetTransportProtocolOption(): %v", err)
	}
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
	ctx, cancel := context.WithCancel(t.Context())
	pt := &proxyTest{p: p, client: client, stop: cancel, done: make(chan struct{})}
	go func() {
		defer close(pt.done)
		p.proxyTCP(ctx, hostConn.(*net.TCPConn), netip.AddrPortFrom(testClientAddr4.Next(), 1234), dst)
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
		{name: "data in proxy", size: 200 << 10},
		{name: "data in proxy, client closed for writing", size: 200 << 10, clientCloses: true},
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

// TestInboundClientNotGone checks that a connection with the same addresses does
// not end one that still has data for the sandbox.
func TestInboundClientNotGone(t *testing.T) {
	pt := newProxyTest(t, 16<<10, 64<<10)
	_ = pt.client.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
	want, _ := pt.client.Write(make([]byte, 64<<20))
	_ = pt.client.CloseWrite()
	pt.p.active.Range(func(tuple, _ any) bool {
		pt.p.endIfClientGone(tuple.(connTuple))
		return true
	})
	if n, err := io.Copy(io.Discard, pt.server); n != int64(want) || err != nil {
		t.Errorf("server got %d bytes, %v, want %d", n, err, want)
	}
}

// sendAndClose makes the client send data that netgofer can take completely but
// the server cannot, and close the connection after d.
func (pt *proxyTest) sendAndClose(t *testing.T, data []byte, d time.Duration) {
	t.Helper()
	// Without this, the proxy waits for the server and not for its last data.
	if err := pt.server.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite(): %v", err)
	}
	if _, err := pt.client.Write(data); err != nil {
		t.Fatalf("Write(): %v", err)
	}
	time.Sleep(d)
	_ = pt.client.Close()
}

// TestInboundClientClosedSlowServer checks that a slow server gets all data after
// the client closed the connection, and that the connection counts for the limit
// during that time.
func TestInboundClientClosedSlowServer(t *testing.T) {
	const reads = 20
	for _, tc := range []struct {
		name string
		// beforeClose and afterClose are how long the server takes no data before
		// and after the client closes the connection.
		beforeClose, afterClose time.Duration
		// delay is the time between two reads.
		delay time.Duration
	}{
		{name: "slow", afterClose: proxyTestStallTimeout / 10, delay: 2 * proxyTestStallTimeout / reads},
		{name: "waits before", beforeClose: 3 * proxyTestStallTimeout / 2, afterClose: 3 * proxyTestStallTimeout / 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			pt := newProxyTest(t, 16<<10, 64<<10)
			data := bytes.Repeat([]byte("0123456789abcdef"), smallBufferSize/16)
			pt.sendAndClose(t, data, tc.beforeClose)
			time.Sleep(tc.afterClose)
			var got []byte
			buf := make([]byte, len(data)/reads)
			for {
				if len(got) < len(data)/2 {
					pt.wantOpen(t)
				}
				n, err := pt.server.Read(buf)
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
				t.Errorf("got %d bytes, want the %d bytes that the client sent", len(got), len(data))
			}
			pt.waitDone(t)
		})
	}
}

// lossyLink drops each segment with data for the server twice. The server then
// does not acknowledge everything at once for longer than the stall timeout, but
// it always makes progress.
type lossyLink struct {
	stack.LinkEndpoint
	mu sync.Mutex
	// drops has the number of drops for each sequence number.
	//
	// +checklocks:mu
	drops map[uint32]int
}

func newLossyLink() *lossyLink {
	return &lossyLink{LinkEndpoint: loopback.New(), drops: make(map[uint32]int)}
}

// MTU implements stack.LinkEndpoint.
func (*lossyLink) MTU() uint32 { return 8 << 10 }

// WritePackets implements stack.LinkEndpoint.
func (l *lossyLink) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	for _, pkt := range pkts.AsSlice() {
		if l.drop(pkt) {
			continue
		}
		var one stack.PacketBufferList
		one.PushBack(pkt)
		if _, err := l.LinkEndpoint.WritePackets(one); err != nil {
			return 0, err
		}
	}
	return pkts.Len(), nil
}

func (l *lossyLink) drop(pkt *stack.PacketBuffer) bool {
	h := header.TCP(pkt.TransportHeader().Slice())
	if pkt.Data().Size() == 0 || h.DestinationPort() != 80 {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.drops[h.SequenceNumber()]++
	return l.drops[h.SequenceNumber()] <= 2
}

// TestInboundClientClosedLossyLink checks that the server gets all data after the
// client closed the connection if packets get lost.
func TestInboundClientClosedLossyLink(t *testing.T) {
	t.Parallel()
	pt := newProxyTestWithLink(t, newLossyLink(), 16<<10, 64<<10)
	pt.sendAndClose(t, make([]byte, smallBufferSize), 0)
	_ = pt.server.SetReadDeadline(time.Now().Add(2 * inboundTestTimeout))
	if n, err := io.Copy(io.Discard, pt.server); n != smallBufferSize || err != nil {
		t.Errorf("server got %d bytes, %v, want %d", n, err, smallBufferSize)
	}
	pt.waitDone(t)
}

// TestInboundClientClosedStalledServer checks that a connection ends after the
// client closed it, even if the sandbox never takes the data. No data must stay in
// memory after that.
func TestInboundClientClosedStalledServer(t *testing.T) {
	data := make([]byte, smallBufferSize)
	for _, tc := range []struct {
		name string
		f    func(pt *proxyTest)
	}{
		{name: "server does not read", f: func(pt *proxyTest) { pt.sendAndClose(t, data, 0) }},
		{name: "sandbox does not respond", f: func(pt *proxyTest) {
			pt.sendAndClose(t, data, 0)
			if err := pt.p.st.DisableNIC(defaultNICID); err != nil {
				t.Errorf("DisableNIC(): %v", err)
			}
		}},
		{name: "client resets after half-close", f: func(pt *proxyTest) {
			_, _ = pt.client.Write(data)
			_ = pt.client.CloseWrite()
			time.Sleep(proxyTestKeepAlive / 4)
			resetHostConn(pt.client)
			_ = pt.server.CloseWrite()
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			pt := newProxyTest(t, 16<<10, 64<<10)
			tc.f(pt)
			pt.waitDone(t)
			for _, ep := range pt.p.st.RegisteredEndpoints() {
				ep, ok := ep.(tcpip.Endpoint)
				if !ok {
					continue
				}
				// netgofer waits for the sandbox in these states.
				if state := tcp.EndpointState(ep.State()); state == tcp.StateLastAck || state == tcp.StateClosing {
					t.Errorf("a connection is in the state %v", state)
				}
			}
		})
	}
}

// TestInboundSandboxGone checks that a client only sees a normal end if it gets
// everything that the server sent before the sandbox exited.
func TestInboundSandboxGone(t *testing.T) {
	const size = 256 << 10
	for _, closed := range []bool{false, true} {
		t.Run(fmt.Sprintf("closed=%t", closed), func(t *testing.T) {
			// The host socket can take all data.
			pt := newProxyTest(t, 2*size, size/8)
			if _, err := pt.server.Write(make([]byte, size)); err != nil {
				t.Fatalf("Write(): %v", err)
			}
			if closed {
				if err := pt.server.CloseWrite(); err != nil {
					t.Fatalf("CloseWrite(): %v", err)
				}
			}
			// The proxy must get everything from the server first.
			time.Sleep(200 * time.Millisecond)
			pt.stop()
			pt.waitDone(t)
			n, err := io.Copy(io.Discard, pt.client)
			if closed && (n != size || err != nil) {
				t.Errorf("client got %d bytes, %v, want %d and a normal end", n, err, size)
			}
			if !closed && err == nil {
				t.Errorf("client got %d bytes and a normal end, want an error", n)
			}
		})
	}
}

// TestInboundSocketOptions checks that accepted sockets inherit maxUnsentBytes.
func TestInboundSocketOptions(t *testing.T) {
	l, err := listenTCP(netip.MustParseAddrPort("127.0.0.1:0"))
	if err != nil {
		t.Fatalf("listenTCP(): %v", err)
	}
	defer l.Close()
	addr := localAddr(t, l.hostSocket)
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
		c, err := p.dialSandboxTCP(t.Context(), connTuple{src: netip.AddrPortFrom(testClientAddr4.Next(), port), dst: dst})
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

func newLoopbackStack(t *testing.T) *stack.Stack {
	t.Helper()
	return newLinkStack(t, loopback.New())
}

// newLinkStack returns a stack that connects to itself with link.
func newLinkStack(t *testing.T, link stack.LinkEndpoint) *stack.Stack {
	t.Helper()
	st := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	t.Cleanup(st.Destroy)
	if err := st.CreateNIC(defaultNICID, link); err != nil {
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
		n := &Netgofer{udsFD: 3, listenersFD: 4, mtu: DefaultMTU, inboundKeepAlive: proxyTestKeepAlive / 10, inboundAddrs: allTestAddrs(t)}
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
	check(it.addr6)
	dialFromLinkLocal(t, netip.AddrPortFrom(it.addr6, tcpPort))
	check(it.addr6)
}

// dialFromLinkLocal connects from an IPv6 link-local address.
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
			// The reset can arrive before Dial returns.
			c, err := d.Dial("tcp6", dst.String())
			if err == nil {
				_ = c.SetReadDeadline(time.Now().Add(inboundTestTimeout))
				wantReset(t, c)
				_ = c.Close()
			} else if !errors.Is(err, syscall.ECONNRESET) {
				t.Fatalf("tcp6: Dial(): %v", err)
			}
			t.Logf("Connected from %v on %s", p.Addr(), i.Name)
			return
		}
	}
	t.Fatal("the host has no IPv6 link-local address")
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
	src := netip.AddrPortFrom(it.addr, freePort(t))
	for _, port := range ports {
		dial(t, it.addr, port)
		c := dialFrom(t, src, netip.AddrPortFrom(it.addr, port))
		_, _ = c.Write([]byte("x"))
		if _, err := io.ReadFull(c, make([]byte, 1)); err != nil {
			t.Errorf("Read() from port %d: %v", port, err)
		}
	}
}

// TestInboundLinkLocalHostAddr checks that netgofer listens on an IPv4 link-local
// address of the pod.
func TestInboundLinkLocalHostAddr(t *testing.T) {
	it := newInboundTest(t, &Netgofer{})
	a := netip.MustParseAddr(testLinkLocalAddr4)
	if err := it.st.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: netip.PrefixFrom(a, a.BitLen()),
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress(): %v", err)
	}
	port := freePort(t)
	it.serve(t, port, func(c net.Conn) {
		_, _ = io.WriteString(c, "x")
		_ = c.Close()
	})
	it.send(t, tcpListener(port))
	if got, err := io.ReadAll(dial(t, a, port)); err != nil || string(got) != "x" {
		t.Errorf("ReadAll() = %q, %v, want \"x\"", got, err)
	}
}

// TestInboundHostAddrsLimit checks that a sandbox cannot make netgofer open any
// number of host sockets.
func TestInboundHostAddrsLimit(t *testing.T) {
	p := &inboundProxy{rejectLog: log.Log()}
	for i := range byte(3) {
		p.addrs = append(p.addrs, netip.AddrFrom4([4]byte{10, 0, 0, i}))
	}
	ls := make([]listeners.Listener, listeners.Max)
	for i := range ls {
		ls[i] = listeners.Listener{Port: uint16(i + 1), IPv4: true}
	}
	if got := len(p.hostAddrs(ls)); got != maxHostSockets {
		t.Errorf("hostAddrs() returned %d addresses for %d listeners, want %d", got, len(ls), maxHostSockets)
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
