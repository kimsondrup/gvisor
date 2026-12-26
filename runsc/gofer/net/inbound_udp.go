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
	"errors"
	"math"
	"net"
	"net/netip"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

const (
	// maxUDPRoutes is the maximum number of cached routes of a udpServer.
	maxUDPRoutes = 256

	// maxHairpinClients is the maximum number of hairpin clients of a udpServer.
	maxHairpinClients = 1024
)

// udpServer forwards datagrams between a host socket and the sandbox sockets
// that are bound to the same address and port. It has no endpoint or goroutine
// for each client, because a client can use many false addresses.
type udpServer struct {
	p     *inboundProxy
	sock  *udpHostSocket
	local netip.AddrPort

	// routes are routes to the sandbox by source address. Only serve uses it.
	routes map[netip.Addr]*stack.Route

	mu sync.Mutex
	// hairpinClients are the clients that the sandbox sees with a hairpin address,
	// by port.
	//
	// +checklocks:mu
	hairpinClients map[uint16]hairpinClient
}

// hairpinClient is a client with an address of the pod.
type hairpinClient struct {
	addr    netip.Addr
	lastUse time.Time
}

// udpServer returns the server for the host socket that is bound to local, or
// nil if there is none.
func (p *inboundProxy) udpServer(local netip.AddrPort) *udpServer {
	p.udpMu.RLock()
	defer p.udpMu.RUnlock()
	return p.udpServers[local]
}

// trackOutboundUDP records a flow that the sandbox started from local, which has
// no udpServer. It returns false if local has one now, and then the caller must
// close c. The caller must call untrackOutboundUDP when the flow ends.
func (p *inboundProxy) trackOutboundUDP(local netip.AddrPort, c *gonet.UDPConn) bool {
	p.udpMu.Lock()
	defer p.udpMu.Unlock()
	if p.udpServers[local] != nil {
		return false
	}
	if p.outboundUDP[local] == nil {
		p.outboundUDP[local] = make(map[*gonet.UDPConn]struct{})
	}
	p.outboundUDP[local][c] = struct{}{}
	return true
}

func (p *inboundProxy) untrackOutboundUDP(local netip.AddrPort, c *gonet.UDPConn) {
	p.udpMu.Lock()
	defer p.udpMu.Unlock()
	delete(p.outboundUDP[local], c)
	if len(p.outboundUDP[local]) == 0 {
		delete(p.outboundUDP, local)
	}
}

// addUDPServer makes s handle the datagrams from and to its address. It ends the
// flows that the sandbox started earlier, because they use another host port.
func (p *inboundProxy) addUDPServer(s *udpServer) {
	p.udpMu.Lock()
	defer p.udpMu.Unlock()
	p.udpServers[s.local] = s
	for c := range p.outboundUDP[s.local] {
		_ = c.Close()
	}
}

func newUDPServer(p *inboundProxy, sock *udpHostSocket, local netip.AddrPort) *udpServer {
	return &udpServer{
		p:              p,
		sock:           sock,
		local:          local,
		routes:         make(map[netip.Addr]*stack.Route),
		hairpinClients: make(map[uint16]hairpinClient),
	}
}

// Close implements io.Closer.
func (s *udpServer) Close() error {
	s.p.udpMu.Lock()
	delete(s.p.udpServers, s.local)
	s.p.udpMu.Unlock()
	return s.sock.Close()
}

// serve forwards datagrams to the sandbox until the host socket is closed.
func (s *udpServer) serve() {
	defer func() {
		for _, r := range s.routes {
			r.Release()
		}
	}()

	bufPtr := udpBufPool.Get().(*[]byte)
	defer udpBufPool.Put(bufPtr)
	buf := *bufPtr
	for {
		n, client, err := s.sock.readFrom(buf)
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			s.p.rejectLog.Warningf("Receiving on udp %v: %v", s.local, err)
			time.Sleep(10 * time.Millisecond)
			continue
		}
		// The sandbox could not answer. The egress filter does not let it send to
		// loopback and link-local addresses, and a hairpin address means a client in
		// the pod.
		if client.Addr().IsLoopback() || client.Addr().IsLinkLocalUnicast() || isHairpinAddr(client.Addr()) {
			continue
		}
		src := s.p.sandboxPeer(client, s.local)
		if src != client {
			s.addHairpinClient(client)
		}
		switch err := s.sendToSandbox(src, buf[:n]); err.(type) {
		case nil, *tcpip.ErrWouldBlock, *tcpip.ErrNoBufferSpace:
			// The datagram is lost if the socket to the sandbox is full.
		default:
			s.p.rejectLog.Warningf("Forwarding udp %v to %v in the sandbox: %v", client, s.local, err)
		}
	}
}

// route returns a route from src to the sandbox. s keeps ownership of it.
func (s *udpServer) route(src netip.Addr) (*stack.Route, tcpip.Error) {
	if r := s.routes[src]; r != nil {
		return r, nil
	}
	r, err := s.p.st.FindRoute(defaultNICID, src, s.local.Addr(), networkProtocol(src), false /* multicastLoop */)
	if err != nil {
		return nil, err
	}
	if len(s.routes) >= maxUDPRoutes {
		// The iteration order of maps is random.
		for a, old := range s.routes {
			old.Release()
			delete(s.routes, a)
			break
		}
	}
	s.routes[src] = r
	return r, nil
}

// sendToSandbox sends a datagram from src to the sandbox. It never waits.
func (s *udpServer) sendToSandbox(src netip.AddrPort, b []byte) tcpip.Error {
	r, err := s.route(src.Addr())
	if err != nil {
		return err
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		ReserveHeaderBytes: header.UDPMinimumSize + int(r.MaxHeaderLength()),
		Payload:            buffer.MakeWithData(b),
	})
	defer pkt.DecRef()
	pkt.TransportProtocolNumber = udp.ProtocolNumber
	hdr := header.UDP(pkt.TransportHeader().Push(header.UDPMinimumSize))
	length := uint16(pkt.Size())
	hdr.Encode(&header.UDPFields{
		SrcPort: src.Port(),
		DstPort: s.local.Port(),
		Length:  length,
	})
	if r.RequiresTXTransportChecksum() {
		xsum := hdr.CalculateChecksum(checksum.Combine(
			r.PseudoHeaderChecksum(udp.ProtocolNumber, length),
			pkt.Data().Checksum(),
		))
		// Zero means that there is no checksum, see RFC 768.
		if xsum != math.MaxUint16 {
			xsum = ^xsum
		}
		hdr.SetChecksum(xsum)
	}
	return r.WritePacket(stack.NetworkHeaderParams{
		Protocol: udp.ProtocolNumber,
		TTL:      r.DefaultTTL(),
	}, pkt)
}

// handleFromSandbox sends a datagram from the sandbox to its destination. It
// returns false if the destination is not allowed. It never waits, because the
// caller handles the other packets from the sandbox too.
func (s *udpServer) handleFromSandbox(id stack.TransportEndpointID, pkt *stack.PacketBuffer) bool {
	hdr := header.UDP(pkt.TransportHeader().Slice())
	lengthValid, csumValid := header.UDPValid(
		hdr,
		func() uint16 { return pkt.Data().Checksum() },
		uint16(pkt.Data().Size()),
		pkt.NetworkProtocolNumber,
		id.Remote.Addr(),
		id.Local.Addr(),
		pkt.RXChecksumValidated)
	if !lengthValid || !csumValid {
		return true
	}
	dst := id.Local
	if a := dst.Addr(); isHairpinAddr(a) {
		client, ok := s.hairpinClient(dst.Port())
		if !ok {
			return false
		}
		dst = client
	} else if !s.p.egressFilter.Allows(a, dst.Port()) {
		s.p.rejectLog.Warningf("Rejecting UDP datagram to disallowed destination %q", dst)
		return false
	}
	if err := s.sock.trySendTo(pkt.Data().AsRange().ToSlice(), dst); err != nil {
		log.Debugf("Sending udp %v to %v: %v", s.local, dst, err)
	}
	return true
}

// addHairpinClient lets the sandbox send to client, which has an address of the
// pod. The sandbox cannot send to other ports of the pod, because processes
// outside the sandbox can use them.
func (s *udpServer) addHairpinClient(client netip.AddrPort) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.hairpinClients[client.Port()]; !ok && len(s.hairpinClients) >= maxHairpinClients {
		for port := range s.hairpinClients {
			delete(s.hairpinClients, port)
			break
		}
	}
	s.hairpinClients[client.Port()] = hairpinClient{addr: client.Addr(), lastUse: time.Now()}
}

// hairpinClient returns the hairpin client that uses port, if there is one.
func (s *udpServer) hairpinClient(port uint16) (netip.AddrPort, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.hairpinClients[port]
	if !ok {
		return netip.AddrPort{}, false
	}
	now := time.Now()
	if now.Sub(c.lastUse) >= s.p.udpIdleTimeout {
		delete(s.hairpinClients, port)
		return netip.AddrPort{}, false
	}
	c.lastUse = now
	s.hairpinClients[port] = c
	return netip.AddrPortFrom(c.addr, port), true
}
