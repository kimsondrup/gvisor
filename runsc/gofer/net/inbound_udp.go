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
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

// udpLinger is how long a host socket stays open after the sandbox closed the
// port. The last answers use another socket to netgofer than the listener
// messages, so they can arrive later.
const udpLinger = 100 * time.Millisecond

// udpServer forwards datagrams between a host socket and the sandbox sockets
// that are bound to the same address and port. It has no endpoint or goroutine
// for each client, because a client can use many false addresses.
type udpServer struct {
	*udpHostSocket
	p     *inboundProxy
	local netip.AddrPort

	// lingerUntil is when run closes the server, or zero if the sandbox has the port
	// open. Only run uses it.
	lingerUntil time.Time
}

// udpServer returns the server for the host socket that is bound to local, or
// nil if there is none.
func (p *inboundProxy) udpServer(local netip.AddrPort) *udpServer {
	p.socketsMu.RLock()
	defer p.socketsMu.RUnlock()
	s, _ := p.sockets[hostAddr{AddrPort: local, udp: true}].(*udpServer)
	return s
}

// outboundUDPConn is the host socket of a flow that the sandbox started from local
// to dst. netgofer hears about a new port later than the first datagram from it, so
// such a flow can start before its address has a udpServer. The flow still receives
// answers after that, but other datagrams must come from the port of the server.
type outboundUDPConn struct {
	net.Conn
	p          *inboundProxy
	local, dst netip.AddrPort
}

// Write implements net.Conn. The egress filter allows dst.
func (c *outboundUDPConn) Write(b []byte) (int, error) {
	// The server can come and go while the flow exists.
	if s := c.p.udpServer(c.local); s != nil {
		s.sendToHost(b, c.dst)
		return len(b), nil
	}
	return c.Conn.Write(b)
}

// serve forwards datagrams to the sandbox until the host socket is closed.
func (s *udpServer) serve() {
	bufPtr := udpBufPool.Get().(*[]byte)
	defer udpBufPool.Put(bufPtr)
	buf := *bufPtr
	for {
		n, client, err := s.readFrom(buf)
		if errors.Is(err, net.ErrClosed) {
			s.p.hostSocketEnded(hostAddr{AddrPort: s.local, udp: true}, s)
			return
		}
		if err != nil {
			s.p.rejectLog.Warningf("Receiving on udp %v: %v", s.local, err)
			time.Sleep(10 * time.Millisecond)
			continue
		}
		if !s.p.udpClientAllowed(client.Addr()) {
			continue
		}
		switch err := s.sendToSandbox(client, buf[:n]); err.(type) {
		case nil, *tcpip.ErrWouldBlock, *tcpip.ErrNoBufferSpace:
			// The datagram is lost if the socket to the sandbox is full.
		default:
			s.p.rejectLog.Warningf("Forwarding udp %v to %v in the sandbox: %v", client, s.local, err)
		}
	}
}

// udpClientAllowed returns false if the sandbox could not answer a client with the
// address a. It drops packets from its own addresses. The egress filter does not
// let it send to link-local addresses, and only to loopback addresses in the mode
// proxy-loopback. That mode is for flows that the sandbox starts. Hairpin addresses
// are only for TCP clients in the pod.
func (p *inboundProxy) udpClientAllowed(a netip.Addr) bool {
	_, own := p.hairpins[a]
	return !own && !a.IsLoopback() && !a.IsLinkLocalUnicast() && !isHairpin(a)
}

// sendToSandbox sends a datagram from src to the sandbox. It never waits.
func (s *udpServer) sendToSandbox(src netip.AddrPort, b []byte) tcpip.Error {
	// Do not cache the route. It keeps src as an address of the NIC, and the stack
	// looks at all of them for each new connection. A client can use many false
	// addresses.
	r, err := s.p.st.FindRoute(defaultNICID, src.Addr(), s.local.Addr(), networkProtocol(src.Addr()), false /* multicastLoop */)
	if err != nil {
		return err
	}
	defer r.Release()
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
	if a := dst.Addr(); isHairpin(a) || !s.p.egressFilter.Allows(a, dst.Port()) {
		s.p.rejectLog.Warningf("Rejecting UDP datagram to disallowed destination %q", dst)
		return false
	}
	s.sendToHost(pkt.Data().AsRange().ToSlice(), dst)
	return true
}

// sendToHost sends a datagram to dst, which must be allowed. It never waits.
func (s *udpServer) sendToHost(b []byte, dst netip.AddrPort) {
	if err := s.trySendTo(b, dst); err != nil {
		log.Debugf("Sending udp %v to %v: %v", s.local, dst, err)
	}
}
