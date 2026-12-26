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

package stack_test

import (
	"net/netip"
	"slices"
	"testing"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/loopback"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

func TestListenerTracker(t *testing.T) {
	const nicID = 1
	addr := netip.MustParseAddr("10.0.0.1")
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	defer s.Destroy()
	if err := s.CreateNIC(nicID, loopback.New()); err != nil {
		t.Fatalf("CreateNIC(): %s", err)
	}
	if err := s.AddProtocolAddress(nicID, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: netip.PrefixFrom(addr, 24),
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress(): %s", err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nicID}})
	tracker := stack.NewListenerTracker()
	s.SetListenerTracker(tracker)

	// check verifies the listeners, and whether they changed since the last call.
	check := func(step string, changed bool, want ...stack.Listener) {
		t.Helper()
		select {
		case <-tracker.Changed():
			if !changed {
				t.Errorf("%s: Changed() has a value, want none", step)
			}
		default:
			if changed {
				t.Errorf("%s: Changed() has no value, want one", step)
			}
		}
		got := tracker.Listeners()
		if !slices.Equal(got, want) {
			t.Fatalf("%s: Listeners() = %+v, want %+v", step, got, want)
		}
	}
	newEP := func(transport tcpip.TransportProtocolNumber, network tcpip.NetworkProtocolNumber) tcpip.Endpoint {
		t.Helper()
		ep, err := s.NewEndpoint(transport, network, new(waiter.Queue))
		if err != nil {
			t.Fatalf("NewEndpoint(): %s", err)
		}
		return ep
	}
	bind := func(ep tcpip.Endpoint, a tcpip.FullAddress) {
		t.Helper()
		if err := ep.Bind(a); err != nil {
			t.Fatalf("Bind(%+v): %s", a, err)
		}
	}
	listen := func(ep tcpip.Endpoint) {
		t.Helper()
		if err := ep.Listen(1); err != nil {
			t.Fatalf("Listen(): %s", err)
		}
	}

	// Two TCP endpoints share a port. Only the first and last change the set.
	tcpListener := stack.Listener{Protocol: tcp.ProtocolNumber, Port: 80, IPv4: true, IPv6: true}
	var eps [2]tcpip.Endpoint
	for i := range eps {
		eps[i] = newEP(tcp.ProtocolNumber, ipv6.ProtocolNumber)
		eps[i].SocketOptions().SetReusePort(true)
		bind(eps[i], tcpip.FullAddress{Port: 80})
	}
	check("TCP bind", false)
	listen(eps[0])
	check("first TCP listen", true, tcpListener)
	listen(eps[1])
	check("second TCP listen", false, tcpListener)
	listen(eps[1])
	check("repeated TCP listen", false, tcpListener)
	eps[0].Close()
	check("first TCP close", false, tcpListener)

	udpListener := stack.Listener{Protocol: udp.ProtocolNumber, Addr: addr, Port: 53, IPv4: true}
	udpEP := newEP(udp.ProtocolNumber, ipv4.ProtocolNumber)
	bind(udpEP, tcpip.FullAddress{Addr: addr, Port: 53})
	check("UDP bind", true, tcpListener, udpListener)

	client := newEP(udp.ProtocolNumber, ipv4.ProtocolNumber)
	bind(client, tcpip.FullAddress{})
	check("UDP bind to any port", false, tcpListener, udpListener)
	client.Close()

	// A connected endpoint only accepts packets from its peer.
	if err := udpEP.Connect(tcpip.FullAddress{Addr: addr, Port: 54}); err != nil {
		t.Fatalf("Connect(): %s", err)
	}
	check("UDP connect", true, tcpListener)
	udpEP.Disconnect()
	check("UDP disconnect", true, tcpListener, udpListener)

	// shutdown(2) stops a TCP listener.
	if err := eps[1].Shutdown(tcpip.ShutdownRead); err != nil {
		t.Fatalf("Shutdown(): %s", err)
	}
	check("TCP shutdown", true, udpListener)
	listen(eps[1])
	check("TCP listen after shutdown", true, udpListener, tcpListener)
	eps[1].Close()
	check("last TCP close", true, udpListener)
	udpEP.Close()
	check("UDP close", true)
}
