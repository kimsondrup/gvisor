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

// Package net implements the netgofer sidecar network proxy.
package net

import (
	"container/list"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/google/subcommands"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"

	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/fdbased"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
	bootpprof "gvisor.dev/gvisor/runsc/boot/pprof"
	"gvisor.dev/gvisor/runsc/cmd/sandboxsetup"
	"gvisor.dev/gvisor/runsc/cmd/util"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/flag"
	egressfilter "gvisor.dev/gvisor/runsc/gofer/net/egressfilter"
	netgoferfilter "gvisor.dev/gvisor/runsc/gofer/net/filter"
	"gvisor.dev/gvisor/runsc/profile"
)

const (
	// DefaultMTU is the MTU assumed for a network link when none is otherwise
	// known. It matches the conventional Ethernet MTU.
	DefaultMTU = 1500

	// inboundGCPercent makes the garbage collector run more often than by default,
	// because clients can make netgofer use much memory.
	inboundGCPercent = 50

	// keepAlivePeriod is the TCP keepalive interval applied to proxied host
	// connections for the peer to send FIN/RST before disappearing.
	keepAlivePeriod = 30 * time.Second

	// drainInterval is how often netgofer checks if the sandbox received the last data.
	drainInterval = 10 * time.Millisecond

	defaultDialTimeout                = 30 * time.Second
	defaultDrainTimeout               = 10 * time.Second
	defaultUDPIdleTimeout             = 30 * time.Second
	maxUDPDatagramSize                = 65535
	defaultMaxActiveConns             = 4096
	defaultNICID          tcpip.NICID = 1
	maxInFlightConns                  = 10000
)

var netgoferCaps = &specs.LinuxCapabilities{}

// inboundCaps lets netgofer listen on ports below
// net.ipv4.ip_unprivileged_port_start.
var inboundCaps = &specs.LinuxCapabilities{
	Bounding:  []string{"CAP_NET_BIND_SERVICE"},
	Effective: []string{"CAP_NET_BIND_SERVICE"},
	Permitted: []string{"CAP_NET_BIND_SERVICE"},
}

// Netgofer implements subcommands.Command for the "netgofer" command.
//
// netgofer acts as a network proxy for gVisor sandboxes (runsc)
// to proxy network traffic over a unix domain socket (UDS) connection. It
// should not be called directly.
//
// It runs a user-space netstack to proxy outbound TCP and UDP traffic and
// intercepts traffic from the sandbox and forwards it to the host network via
// host sockets (translating source IP to host/pod IP).
//
// If --passt-fd is set, netgofer runs in passt mode instead: it copies packets
// between the sandbox and a passt process, which opens the host sockets. See
// passt.go.
//
// Limitations:
//   - Only TCP and UDP traffic is supported. Inbound traffic is only supported
//     if --listeners-fd is set. See inbound.go.
//   - Link-local destinations (169.254.0.0/16 and fe80::/10, including GCE
//     metadata DNS 169.254.169.254 and NodeLocal DNSCache 169.254.20.10) are
//     blocked by the egress filter.
//   - Network connection preservation across save/restore is not supported, existing
//     connections will be reset upon restore.
type Netgofer struct {
	util.InternalSubCommand

	udsFD          int
	passtFD        int
	listenersFD    int
	mtu            int
	applyCaps      bool
	allowLoopback  bool
	disableSeccomp bool
	maxActiveConns int
	udpIdleTimeout time.Duration

	// inboundKeepAlive replaces keepAlivePeriod for inbound connections if it is
	// not zero. Only tests set it.
	inboundKeepAlive time.Duration
	// inboundAddrs is a comma-separated list of the addresses of the sandbox.
	inboundAddrs string
	// drainTimeout is how long one side of a TCP connection can take no data after
	// the other side is gone.
	drainTimeout   time.Duration
	activeConns    chan struct{}
	inbound        *inboundProxy
	udpFlows       udpFlows
	egressFilter   *egressfilter.Filter
	ready          chan struct{}
	dialContext    func(ctx context.Context, network, addr string) (net.Conn, error)
	profileFDs     profile.FDArgs
	profileEnabled bool
}

// Name implements subcommands.Command.
func (*Netgofer) Name() string {
	return "netgofer"
}

// Synopsis implements subcommands.Command.
func (*Netgofer) Synopsis() string {
	return "launch a netgofer process that proxies network traffic for all containers in the sandbox"
}

// Usage implements subcommands.Command.
func (*Netgofer) Usage() string {
	return "netgofer [flags] <sandbox ID>\n"
}

// SetFlags implements subcommands.Command.
func (n *Netgofer) SetFlags(f *flag.FlagSet) {
	f.IntVar(&n.udsFD, "uds-fd", -1, "FD of the host side UDS")
	f.IntVar(&n.passtFD, "passt-fd", -1, "FD of a connected SOCK_STREAM socket to passt. If set, netgofer runs in passt mode")
	f.IntVar(&n.listenersFD, "listeners-fd", -1, "FD of a SOCK_SEQPACKET socket on which the sandbox sends its listeners. If set, netgofer forwards inbound connections to them")
	f.IntVar(&n.mtu, "mtu", DefaultMTU, "MTU for the network interface")
	f.BoolVar(&n.applyCaps, "apply-caps", true, "if true, apply capabilities to restrict what the netgofer process can do")
	f.IntVar(&n.maxActiveConns, "max-active-conns", defaultMaxActiveConns, "maximum number of concurrent outbound connections and flows. Inbound TCP connections have a separate limit of the same size")
	f.StringVar(&n.inboundAddrs, "inbound-addrs", "", "comma-separated list of the addresses that the sandbox has on its link to netgofer. netgofer listens only on these addresses")
	n.profileFDs.SetFromFlags(f)
	f.BoolVar(&n.allowLoopback, "allow-loopback", false, "if true, allow forwarding traffic destined to loopback addresses in the netgofer network namespace")
}

// Execute implements subcommands.Command.
func (n *Netgofer) Execute(_ context.Context, f *flag.FlagSet, args ...any) subcommands.ExitStatus {
	if n.udsFD < 0 {
		n.closeFDs()
		if f.Usage != nil {
			f.Usage()
		}
		return subcommands.ExitUsageError
	}
	if f.NArg() != 1 {
		n.closeFDs()
		if f.Usage != nil {
			f.Usage()
		}
		return subcommands.ExitUsageError
	}
	sandboxID := f.Arg(0)

	if len(args) == 0 {
		n.closeFDs()
		return util.Errorf("missing config")
	}
	conf, ok := args[0].(*config.Config)
	if !ok {
		n.closeFDs()
		return util.Errorf("first argument must be *config.Config, got %T", args[0])
	}

	// Set traceback level.
	debug.SetTraceback(conf.Traceback)

	log.Infof("Starting netgofer for sandbox %q", sandboxID)

	if n.applyCaps {
		if config.CgoEnabled {
			log.Warningf("PERF: Need to re-exec in order to drop capabilities, due to cgo build. This slows down gVisor startup. Use a pure-Go gVisor build for faster startup.")
			// Clear FD_CLOEXEC so that the FDs survive re-exec.
			for _, fd := range []int{n.udsFD, n.passtFD, n.listenersFD} {
				if fd < 0 {
					continue
				}
				if _, _, errno := unix.RawSyscall(unix.SYS_FCNTL, uintptr(fd), unix.F_SETFD, 0); errno != 0 {
					n.closeFDs()
					return util.Errorf("error clearing CLOEXEC on FD %d: %v", fd, errno)
				}
			}
			reexecArgs := sandboxsetup.PrepareArgs(n.Name(), f, map[string]string{"apply-caps": "false"})
			util.Fatalf("setCapsAndCallSelf(%v, %v): %v", reexecArgs, n.caps(), sandboxsetup.SetCapsAndCallSelf(reexecArgs, n.caps()))
			panic("unreachable")
		}
		if err := sandboxsetup.ApplyCapsAllThreads(n.caps(), nil); err != nil {
			n.closeFDs()
			return util.Errorf("dropping capabilities: %v", err)
		}
	}

	// Initialize custom profilers and start profiling before installing seccomp
	// filters in runPasstMode/runProxyMode.
	profileOpts := profile.MakeOpts(&n.profileFDs, conf.ProfileGCInterval)
	n.profileEnabled = profileOpts.Enabled()
	if profileOpts.PprofEnabled() {
		bootpprof.Initialize()
	}
	stopProfiling := profile.Start(profileOpts)
	defer stopProfiling()

	if n.passtFD >= 0 {
		return n.runPasstMode(conf)
	}
	return n.runProxyMode(conf)
}

// caps returns the capabilities that netgofer keeps.
func (n *Netgofer) caps() *specs.LinuxCapabilities {
	if n.listenersFD >= 0 {
		return inboundCaps
	}
	return netgoferCaps
}

// closeFDs closes the FDs that netgofer received from runsc. Execute calls it
// on error paths before the FDs are handed to a run mode.
func (n *Netgofer) closeFDs() {
	if n.udsFD >= 0 {
		_ = unix.Close(n.udsFD)
	}
	if n.passtFD >= 0 {
		_ = unix.Close(n.passtFD)
	}
	if n.listenersFD >= 0 {
		_ = unix.Close(n.listenersFD)
	}
}

func (n *Netgofer) runProxyMode(conf *config.Config) subcommands.ExitStatus {
	if conf.Netgofer.AllowLoopback() {
		n.allowLoopback = true
	}
	log.Infof("Running in proxy mode (allowLoopback=%v)", n.allowLoopback)

	ctx, cancel := context.WithCancel(context.Background())
	var (
		wg         sync.WaitGroup
		wgMu       sync.Mutex
		stopping   bool
		linkEP     stack.LinkEndpoint
		linkEPDone bool
	)
	allowLoopback := n.allowLoopback
	st := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocolWithOptions(ipv4.Options{
				AllowExternalLoopbackTraffic: allowLoopback,
			}),
			ipv6.NewProtocolWithOptions(ipv6.Options{
				AllowExternalLoopbackTraffic: allowLoopback,
			}),
		},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol,
			udp.NewProtocol,
		},
	})
	defer func() {
		if linkEP != nil && !linkEPDone {
			linkEP.Close()
			linkEP.Wait()
		}
		wgMu.Lock()
		stopping = true
		wgMu.Unlock()
		cancel()
		st.Close()
		wg.Wait()
		st.Wait()
		_ = unix.Close(n.udsFD)
	}()

	if n.mtu <= 0 {
		n.mtu = DefaultMTU
	}
	mtu := uint32(n.mtu)

	gvisorGSO := conf.GVisorGSO
	var gsoMaxSize uint32 = tcpip.GVisorGSOMaxSize
	if !gvisorGSO {
		gsoMaxSize = 0
	}
	txChecksumOffload := conf.TXChecksumOffload
	rxChecksumOffload := conf.RXChecksumOffload
	gvisorGRO := conf.GVisorGRO
	if txChecksumOffload {
		rxChecksumOffload = true
	}

	// Query local interface addresses and initialize the egress filter before
	// installing seccomp filters (which disallow netlink sockets) so
	// proxyOutboundRequest can reject connections targeting netgofer's own
	// network namespace IPs.
	if n.egressFilter == nil {
		f, err := egressfilter.New(egressfilter.Options{
			AllowLoopback: n.allowLoopback,
		})
		if err != nil {
			log.Warningf("Failed to initialize egress filter: %v", err)
			return subcommands.ExitFailure
		}
		n.egressFilter = f
	}

	// Add default routes and register the TCP and UDP forwarders before
	// creating/attaching the NIC so that packets arriving immediately upon NIC
	// attachment are routed to the forwarders.
	st.SetRouteTable([]tcpip.Route{
		{
			Destination: header.IPv4EmptySubnet,
			NIC:         defaultNICID,
		},
		{
			Destination: header.IPv6EmptySubnet,
			NIC:         defaultNICID,
		},
	})

	maxActive := n.maxActiveConns
	if maxActive <= 0 {
		maxActive = defaultMaxActiveConns
	}
	n.activeConns = make(chan struct{}, maxActive)

	if n.listenersFD >= 0 {
		addrs, err := parseAddrs(n.inboundAddrs)
		if err != nil {
			log.Warningf("Failed to parse --inbound-addrs: %v", err)
			return subcommands.ExitFailure
		}
		if n.inbound, err = newInboundProxy(st, n.listenersFD, addrs, n.egressFilter, maxActive); err != nil {
			log.Warningf("Failed to initialize inbound proxy: %v", err)
			return subcommands.ExitFailure
		}
		if n.inbound.excludedPorts, err = conf.NetgoferInboundExcludedPorts(); err != nil {
			log.Warningf("Failed to initialize inbound proxy: %v", err)
			return subcommands.ExitFailure
		}
		debug.SetGCPercent(inboundGCPercent)
		if n.inboundKeepAlive > 0 {
			n.inbound.keepAlive = n.inboundKeepAlive
		}
	}

	tcpForwarder := tcp.NewForwarder(st, 0, maxInFlightConns, func(r *tcp.ForwarderRequest) {
		wgMu.Lock()
		if stopping {
			wgMu.Unlock()
			r.Complete(true)
			return
		}
		wg.Add(1)
		wgMu.Unlock()
		defer wg.Done()
		n.proxyOutboundRequest(ctx, r)
	})
	st.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpForwarder.HandlePacket)

	udpRejectLog := log.BasicRateLimitedLogger(time.Minute)
	udpForwarder := udp.NewForwarder(st, func(r *udp.ForwarderRequest) bool {
		return n.handleOutboundUDPRequest(ctx, &wg, &wgMu, &stopping, udpRejectLog, r)
	})
	st.SetTransportProtocolHandler(udp.ProtocolNumber, func(id stack.TransportEndpointID, pkt *stack.PacketBuffer) bool {
		if n.inbound != nil {
			if s := n.inbound.udpServer(id.Remote); s != nil {
				return s.handleFromSandbox(id, pkt)
			}
		}
		return udpForwarder.HandlePacket(id, pkt)
	})

	var (
		closeErrMu sync.Mutex
		closeErr   tcpip.Error
	)
	// fdbased.New must run before netgoferfilter.Install because it calls
	// fstat on the UDS FD, which is disallowed by the seccomp filter.
	var err error
	linkEP, err = fdbased.New(&fdbased.Options{
		FDs:                []int{n.udsFD},
		MTU:                mtu,
		EthernetHeader:     false, // IP-only packets over UDS
		PacketDispatchMode: fdbased.RecvMMsg,
		GSOMaxSize:         gsoMaxSize,
		GVisorGSOEnabled:   gvisorGSO,
		TXChecksumOffload:  txChecksumOffload,
		RXChecksumOffload:  rxChecksumOffload,
		GRO:                gvisorGRO,
		ClosedFunc: func(err tcpip.Error) {
			closeErrMu.Lock()
			defer closeErrMu.Unlock()
			closeErr = err
		},
	})
	if err != nil {
		log.Warningf("Failed to create fdbased LinkEndpoint: %v", err)
		return subcommands.ExitFailure
	}

	if !n.disableSeccomp {
		if err := netgoferfilter.Install(netgoferfilter.Options{
			ProfileEnabled: conf.ProfileEnable || n.profileEnabled,
			CgoEnabled:     config.CgoEnabled,
			Mode:           netgoferfilter.ProxyMode,
			Inbound:        n.inbound != nil,
		}); err != nil {
			log.Warningf("Failed to install seccomp filters: %v", err)
			return subcommands.ExitFailure
		}
	}

	if err := st.CreateNIC(defaultNICID, linkEP); err != nil {
		log.Warningf("Failed to CreateNIC: %v", err)
		return subcommands.ExitFailure
	}

	// Enable address spoofing so that the NIC can send packets from any source
	// address (required to reply to sentry with the original destination IP).
	if err := st.SetSpoofing(defaultNICID, true); err != nil {
		log.Warningf("Failed to SetSpoofing: %v", err)
		return subcommands.ExitFailure
	}

	// Enable promiscuous mode so that the stack accepts all packets
	// destined for external IPs, allowing the Forwarders to intercept them.
	if err := st.SetPromiscuousMode(defaultNICID, true); err != nil {
		log.Warningf("Failed to SetPromiscuousMode: %v", err)
		return subcommands.ExitFailure
	}

	log.Infof("TCP and UDP forwarders registered")
	if n.inbound != nil {
		wg.Go(func() { n.inbound.run(ctx) })
	}
	if n.ready != nil {
		close(n.ready)
	}

	linkEP.Wait()
	linkEPDone = true
	closeErrMu.Lock()
	linkErr := closeErr
	closeErrMu.Unlock()
	if linkErr != nil {
		switch linkErr.(type) {
		case *tcpip.ErrConnectionReset, *tcpip.ErrClosedForReceive:
			// Normal peer disconnect when the sandbox closes its end of the
			// SOCK_SEQPACKET UDS socket (POLLHUP -> ECONNRESET, or 0-length
			// recvmmsg -> ErrClosedForReceive).
		default:
			log.Warningf("UDS link endpoint closed with error: %v", linkErr)
			return subcommands.ExitFailure
		}
	}
	log.Infof("UDS socket peer closed (Sandbox exited). Proxy exiting...")
	return subcommands.ExitSuccess
}

// parseAddrs parses a comma-separated list of addresses.
func parseAddrs(list string) ([]netip.Addr, error) {
	if list == "" {
		return nil, nil
	}
	var addrs []netip.Addr
	for _, s := range strings.Split(list, ",") {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, err
		}
		addrs = append(addrs, a)
	}
	return addrs, nil
}

// proxyOutboundRequest forwards a single intercepted TCP connection from the
// sandbox to the host network.
//
// Source IP preservation for outbound traffic: when forwarding outbound traffic
// to the host (via net.Dial), the original source IP of the sandbox is NOT
// preserved. Instead, the host kernel assigns the source IP of the interface
// used to route the traffic.
//
// If netgofer is running in the pod's network namespace, this source IP will
// naturally be the pod's IP. If the sandbox is also configured to use actual
// pod IP (instead of a dummy IP like 10.0.0.2), then the source IP is
// effectively "preserved" from the network's perspective because both sentry
// and the host kernel use the same pod IP.
func (n *Netgofer) proxyOutboundRequest(ctx context.Context, r *tcp.ForwarderRequest) {
	id := r.ID()
	originalDst := id.Local.String()
	log.Debugf("Connection target: %q", originalDst)

	if !n.egressFilter.Allows(id.Local.Addr(), id.Local.Port()) {
		log.Warningf("Rejecting connection to disallowed destination %q", originalDst)
		r.Complete(true)
		return
	}

	if n.acquireConn() {
		defer func() { <-n.activeConns }()
	} else {
		log.Warningf("Rejecting connection to %q: max active connections (%d) reached", originalDst, cap(n.activeConns))
		r.Complete(true)
		return
	}

	dial := n.dialContext
	if dial == nil {
		dialer := net.Dialer{
			Timeout:   defaultDialTimeout,
			KeepAlive: keepAlivePeriod,
		}
		if n.inbound != nil {
			dialer.Control = reuseAddressControl
		}
		dial = dialer.DialContext
	}
	// Netgofer to host connection.
	hostConn, err := dial(ctx, "tcp", originalDst)
	if err != nil {
		log.Warningf("Failed to dial dynamic target %q: %v", originalDst, err)
		r.Complete(true)
		return
	}
	defer hostConn.Close()

	// Sandbox to netgofer connection.
	var wq waiter.Queue
	ep, eperr := r.CreateEndpoint(&wq)
	if eperr != nil {
		log.Warningf("Failed to create endpoint for target %q: %v", originalDst, eperr)
		r.Complete(true)
		return
	}
	r.Complete(false)
	c := gonet.NewTCPConn(&wq, ep)
	defer c.Close()

	// Ensure both sides of the proxied connection are closed immediately if
	// runProxyMode shuts down while splice is blocked on an idle hostConn.Read.
	stopCancel := context.AfterFunc(ctx, func() {
		_ = c.Close()
		_ = hostConn.Close()
	})
	defer stopCancel()

	log.Debugf("Dynamically forwarding TCP stream to: %q", originalDst)
	host := hostConn
	if tc, ok := hostConn.(*net.TCPConn); ok {
		host = &hostTCPConn{Conn: tc, ctx: ctx, tcp: tc}
	}
	drainTimeout := n.drainTimeout
	if drainTimeout <= 0 {
		drainTimeout = defaultDrainTimeout
	}
	splice(outboundTCPConn{TCPConn: c, ctx: ctx, ep: ep, drainTimeout: drainTimeout}, host, drainTimeout)
	log.Debugf("Dynamic forwarding stream completed")
}

// udpFlows has the UDP flows that hold a slot of Netgofer.activeConns.
type udpFlows struct {
	mu sync.Mutex
	// lru has the *gonet.UDPConn of each flow. The first one is idle for the
	// longest time.
	// +checklocks:mu
	lru list.List
	// +checklocks:mu
	elements map[*gonet.UDPConn]*list.Element
}

func (f *udpFlows) add(c *gonet.UDPConn) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.elements == nil {
		f.elements = make(map[*gonet.UDPConn]*list.Element)
	}
	f.elements[c] = f.lru.PushBack(c)
}

// use marks a flow as the last one that had a datagram.
func (f *udpFlows) use(c *gonet.UDPConn) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if e, ok := f.elements[c]; ok {
		f.lru.MoveToBack(e)
	}
}

// remove returns false if the flow was evicted.
func (f *udpFlows) remove(c *gonet.UDPConn) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	e, ok := f.elements[c]
	if ok {
		f.lru.Remove(e)
		delete(f.elements, c)
	}
	return ok
}

// evict ends the flow that is idle for the longest time. The caller gets its slot.
// It returns false if there is no flow.
func (f *udpFlows) evict() bool {
	f.mu.Lock()
	e := f.lru.Front()
	if e == nil {
		f.mu.Unlock()
		return false
	}
	c := f.lru.Remove(e).(*gonet.UDPConn)
	delete(f.elements, c)
	f.mu.Unlock()
	_ = c.Close()
	return true
}

// acquireConn gets a slot for a new connection. If there is none, it evicts a UDP
// flow: UDP has no end of a connection, so most flows only wait for their idle
// timeout, for example after a DNS answer. This is similar to early_drop() in Linux,
// which drops short flows if the connection tracking table is full.
func (n *Netgofer) acquireConn() bool {
	select {
	case n.activeConns <- struct{}{}:
		return true
	default:
		return n.udpFlows.evict()
	}
}

func (n *Netgofer) handleOutboundUDPRequest(ctx context.Context, wg *sync.WaitGroup, wgMu *sync.Mutex, stopping *bool, rejectLog log.Logger, r *udp.ForwarderRequest) bool {
	originalDst := r.ID().Local
	if log.IsLogging(log.Debug) {
		log.Debugf("UDP target: %q", originalDst)
	}

	if !n.egressFilter.Allows(originalDst.Addr(), originalDst.Port()) {
		rejectLog.Warningf("Rejecting UDP datagram to disallowed destination %q", originalDst)
		return false
	}

	wgMu.Lock()
	if *stopping {
		wgMu.Unlock()
		return false
	}
	if !n.acquireConn() {
		wgMu.Unlock()
		rejectLog.Warningf("Rejecting UDP flow to %q: max active connections (%d) reached", originalDst, cap(n.activeConns))
		return false
	}
	var wq waiter.Queue
	ep, eperr := r.CreateEndpoint(&wq)
	if eperr != nil {
		<-n.activeConns
		wgMu.Unlock()
		rejectLog.Warningf("Failed to create UDP endpoint for target %q: %v", originalDst, eperr)
		return false
	}
	wg.Add(1)
	wgMu.Unlock()

	c := gonet.NewUDPConn(&wq, ep)
	sandboxAddr := r.ID().Remote
	n.udpFlows.add(c)
	go func() {
		defer wg.Done()
		defer func() {
			// If the flow was evicted, its slot already belongs to another
			// connection.
			if n.udpFlows.remove(c) {
				<-n.activeConns
			}
		}()
		defer c.Close()
		n.proxyOutboundUDP(ctx, c, sandboxAddr, originalDst)
	}()
	return true
}

// reuseAddressControl lets the sandbox listen on the port that the host chose for
// an outbound connection. The sandbox does not know that this port is in use.
func reuseAddressControl(_, _ string, c syscall.RawConn) error {
	var sockoptErr error
	if err := c.Control(func(fd uintptr) {
		sockoptErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
	}); err != nil {
		return err
	}
	return sockoptErr
}

func disableUDPBroadcastControl(_, _ string, c syscall.RawConn) error {
	var sockoptErr error
	if err := c.Control(func(fd uintptr) {
		sockoptErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_BROADCAST, 0)
	}); err != nil {
		return err
	}
	return sockoptErr
}

func newOutboundUDPDialer() net.Dialer {
	return net.Dialer{
		Timeout: defaultDialTimeout,
		Control: disableUDPBroadcastControl,
	}
}

func (n *Netgofer) proxyOutboundUDP(ctx context.Context, c *gonet.UDPConn, sandboxAddr, originalDst netip.AddrPort) {
	dial := n.dialContext
	if dial == nil {
		dialer := newOutboundUDPDialer()
		dial = dialer.DialContext
	}
	hostConn, err := dial(ctx, "udp", originalDst.String())
	if err != nil {
		log.Warningf("Failed to dial UDP target %q: %v", originalDst, err)
		return
	}
	if n.inbound != nil {
		hostConn = &outboundUDPConn{Conn: hostConn, p: n.inbound, local: sandboxAddr, dst: originalDst}
	}
	defer hostConn.Close()

	stopCancel := context.AfterFunc(ctx, func() {
		_ = c.Close()
		_ = hostConn.Close()
	})
	defer stopCancel()

	idleTimeout := n.udpIdleTimeout
	if idleTimeout <= 0 {
		idleTimeout = defaultUDPIdleTimeout
	}

	log.Debugf("Dynamically forwarding UDP datagrams to: %q", originalDst)
	spliceUDP(c, hostConn, idleTimeout, func() { n.udpFlows.use(c) })
	log.Debugf("Dynamic UDP forwarding completed for: %q", originalDst)
}

var udpBufPool = sync.Pool{
	New: func() any {
		buf := make([]byte, maxUDPDatagramSize)
		return &buf
	},
}

// spliceUDP copies datagrams in both directions until neither side sent one for
// idleTimeout. It calls onDatagram for each datagram.
func spliceUDP(c1, c2 net.Conn, idleTimeout time.Duration, onDatagram func()) {
	var (
		mu           sync.Mutex
		lastDeadline time.Time
	)
	refreshDeadlines := func(force bool) {
		now := time.Now()
		mu.Lock()
		if !force && lastDeadline.Sub(now) >= idleTimeout/2 {
			mu.Unlock()
			return
		}
		deadline := now.Add(idleTimeout)
		lastDeadline = deadline
		mu.Unlock()
		_ = c1.SetReadDeadline(deadline)
		_ = c2.SetReadDeadline(deadline)
	}
	refreshDeadlines(true)

	copyDatagrams := func(dst, src net.Conn) {
		bufPtr := udpBufPool.Get().(*[]byte)
		defer udpBufPool.Put(bufPtr)
		buf := *bufPtr
		for {
			nr, err := src.Read(buf)
			if nr > 0 || err == nil {
				refreshDeadlines(false)
				onDatagram()
				if _, werr := dst.Write(buf[:nr]); werr != nil {
					break
				}
			}
			if err != nil {
				break
			}
		}
		_ = dst.Close()
		_ = src.Close()
	}

	done := make(chan struct{})
	go func() {
		copyDatagrams(c2, c1)
		close(done)
	}()
	copyDatagrams(c1, c2)
	<-done
	_ = c1.SetReadDeadline(time.Time{})
	_ = c2.SetReadDeadline(time.Time{})
}

type closeWriter interface {
	CloseWrite() error
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(closeWriter); ok {
		_ = cw.CloseWrite()
	} else {
		_ = c.Close()
	}
}

// resetter is a connection that can be closed with a reset, so that the peer does
// not take it for the normal end of the data.
type resetter interface {
	reset()
}

func reset(c net.Conn) {
	if r, ok := c.(resetter); ok {
		r.reset()
	} else {
		_ = c.Close()
	}
}

// hostTCPConn is a connection to the host network.
type hostTCPConn struct {
	net.Conn
	ctx context.Context
	tcp *net.TCPConn

	writeMu sync.Mutex
	// writeErr is the error of the last Write.
	//
	// +checklocks:writeMu
	writeErr error
}

// Read implements net.Conn. Linux reports a reset only once. If Write got the error,
// Linux returns EOF here, and Read returns the error instead.
func (c *hostTCPConn) Read(b []byte) (int, error) {
	n, err := c.tcp.Read(b)
	if err != io.EOF || c.tcp.CloseRead() == nil {
		return n, err
	}
	// The connection does not exist anymore, so a Write does not hold the lock for
	// long. EPIPE means that the peer closed the connection before the reset, or that
	// a Read got the error.
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.writeErr != nil && !errors.Is(c.writeErr, unix.EPIPE) {
		return n, c.writeErr
	}
	return n, err
}

// Write implements net.Conn.
func (c *hostTCPConn) Write(b []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	n, err := c.tcp.Write(b)
	c.writeErr = err
	return n, err
}

// CloseWrite implements closeWriter.
func (c *hostTCPConn) CloseWrite() error {
	return c.tcp.CloseWrite()
}

// reset does not wait until the peer received the data that is already written. The
// application that resets a connection cannot rely on that on Linux either.
func (c *hostTCPConn) reset() {
	// If netgofer stops, the host still sends the data that is already written.
	if c.ctx.Err() == nil {
		_ = c.tcp.SetLinger(0)
	}
	_ = c.tcp.Close()
}

// outboundTCPConn is a connection to the sandbox.
type outboundTCPConn struct {
	*gonet.TCPConn
	ctx          context.Context
	ep           tcpip.Endpoint
	drainTimeout time.Duration
}

// Read implements net.Conn. Like Linux, netstack reports a reset only once. If Write
// got the error, netstack returns EOF here, and Read returns an error instead.
func (c outboundTCPConn) Read(b []byte) (int, error) {
	n, err := c.TCPConn.Read(b)
	// After a FIN from the sandbox, a reset leads to StateClose.
	if err == io.EOF && tcp.EndpointState(c.ep.State()) == tcp.StateError {
		err = unix.ECONNRESET
	}
	return n, err
}

// reset waits until the sandbox received the data that is already written, because
// a reset discards the rest. It stops if there is no progress for drainTimeout.
func (c outboundTCPConn) reset() {
	ticker := time.NewTicker(drainInterval)
	defer ticker.Stop()
	size, progress := 0, time.Now()
	for {
		n := c.ep.(*tcp.Endpoint).SendQueueSize()
		if state := tcp.EndpointState(c.ep.State()); n == 0 || state == tcp.StateError || state == tcp.StateClose {
			break
		}
		if n != size {
			size, progress = n, time.Now()
		} else if time.Since(progress) >= c.drainTimeout {
			break
		}
		select {
		case <-c.ctx.Done():
			return
		case <-ticker.C:
		}
	}
	c.ep.Abort()
}

// errorReader keeps the error of its last Read, because io.Copy does not tell
// whether an error is from the reader or the writer.
type errorReader struct {
	io.Reader
	// onRead is called after each Read.
	onRead func()
	err    error
}

func (r *errorReader) Read(b []byte) (int, error) {
	n, err := r.Reader.Read(b)
	r.err = err
	r.onRead()
	return n, err
}

// splice copies data bidirectionally until both directions end, and then closes
// both connections. It passes half-closes and resets on. If one connection is gone,
// the other one still gets the data that came before that, unless it takes no data
// for drainTimeout. Each proxied connection uses 2 goroutines (incoming and outgoing
// traffic).
func splice(sandbox, host net.Conn, drainTimeout time.Duration) {
	var draining atomic.Bool
	limitWrites := func(c net.Conn) {
		_ = c.SetWriteDeadline(time.Now().Add(drainTimeout))
	}
	copyOneWay := func(dst, src net.Conn) error {
		r := &errorReader{Reader: src, onRead: func() {
			if draining.Load() {
				limitWrites(dst)
			}
		}}
		_, err := io.Copy(dst, r)
		switch {
		case err == nil:
			closeWrite(dst)
		case r.err != nil && r.err != io.EOF:
			// This also ends the other copy.
			reset(dst)
		default:
			// dst is gone. The other copy ends after the data that came from dst
			// before that, for example an answer to a request that is too large. It
			// can already be waiting in a write.
			draining.Store(true)
			limitWrites(src)
		}
		return err
	}
	done := make(chan error, 1)
	go func() {
		done <- copyOneWay(host, sandbox)
	}()
	toSandboxErr := copyOneWay(sandbox, host)
	toHostErr := <-done
	if toSandboxErr != nil || toHostErr != nil {
		// Close would discard data that the sandbox did not receive yet, if there is
		// data from the sandbox that nobody read.
		reset(sandbox)
	}
	if toHostErr != nil {
		reset(host)
	}
	_ = sandbox.Close()
	_ = host.Close()
}
