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

package boot

import (
	"net/netip"
	"slices"
	"testing"

	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/runsc/gofer/net/listeners"
)

func TestExternalListeners(t *testing.T) {
	const nic = 2
	addr := netip.MustParseAddr("10.0.0.1")
	got := externalListeners([]stack.Listener{
		{Protocol: tcp.ProtocolNumber, Port: 1, IPv4: true, IPv6: true},
		{Protocol: udp.ProtocolNumber, Port: 2, Addr: addr, IPv4: true},
		{Protocol: tcp.ProtocolNumber, Port: 3, NIC: nic, IPv4: true},
		{Protocol: tcp.ProtocolNumber, Port: 4, NIC: nic + 1, IPv4: true},
		{Protocol: tcp.ProtocolNumber, Port: 5, Addr: netip.MustParseAddr("127.0.0.1"), IPv4: true},
		{Protocol: tcp.ProtocolNumber, Port: 6, Addr: netip.IPv6Loopback(), IPv6: true},
		{Protocol: udp.ProtocolNumber, Port: 7, Addr: netip.MustParseAddr("224.0.0.1"), IPv4: true},
	}, nic)
	want := []listeners.Listener{
		{Port: 1, IPv4: true, IPv6: true},
		{UDP: true, Port: 2, Addr: addr, IPv4: true},
		{Port: 3, IPv4: true},
	}
	if !slices.Equal(got, want) {
		t.Errorf("externalListeners() = %+v, want %+v", got, want)
	}
}
