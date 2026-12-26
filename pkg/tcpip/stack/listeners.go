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

package stack

import (
	"cmp"
	"maps"
	"net/netip"
	"slices"

	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

// Listener describes transport endpoints that accept packets from any remote
// address: listening TCP endpoints, and UDP endpoints that are bound to a port
// that the application chose and are not connected.
type Listener struct {
	Protocol tcpip.TransportProtocolNumber

	// NIC is the only NIC that the endpoints accept packets from. It is zero
	// if they accept packets from all NICs.
	NIC tcpip.NICID

	// Addr is the local address. It is the zero Addr if the endpoints accept
	// packets for all local addresses.
	Addr netip.Addr
	Port uint16

	// IPv4 and IPv6 are the IP versions that the endpoints accept.
	IPv4 bool
	IPv6 bool
}

// NewListener returns the Listener for an endpoint that is bound to local.
func NewListener(proto tcpip.TransportProtocolNumber, netProtos []tcpip.NetworkProtocolNumber, nic tcpip.NICID, local netip.AddrPort) Listener {
	l := Listener{
		Protocol: proto,
		NIC:      nic,
		Port:     local.Port(),
	}
	if a := local.Addr(); a.IsValid() && !a.IsUnspecified() {
		l.Addr = a
	}
	for _, p := range netProtos {
		switch p {
		case header.IPv4ProtocolNumber:
			l.IPv4 = true
		case header.IPv6ProtocolNumber:
			l.IPv6 = true
		}
	}
	return l
}

// ListenerTracker tracks the listeners of a Stack.
type ListenerTracker struct {
	// changed has a buffer of one, so that a change is never missed.
	changed chan struct{}

	mu sync.Mutex
	// +checklocks:mu
	listeners map[Listener]*trackedListener
	// nextSeq is the seq of the next new listener.
	//
	// +checklocks:mu
	nextSeq uint64
}

type trackedListener struct {
	// count is the number of endpoints. Several endpoints can share a port with
	// SO_REUSEPORT.
	count int
	// seq is lower for older listeners.
	seq uint64
}

// NewListenerTracker returns a tracker without listeners.
func NewListenerTracker() *ListenerTracker {
	return &ListenerTracker{
		changed:   make(chan struct{}, 1),
		listeners: make(map[Listener]*trackedListener),
	}
}

// Changed returns a channel that receives a value after the set of listeners
// changes. Several changes can result in one value.
func (t *ListenerTracker) Changed() <-chan struct{} {
	return t.changed
}

// Listeners returns the current listeners, oldest first. A caller that can only
// use some of them then keeps the same ones when new listeners start.
func (t *ListenerTracker) Listeners() []Listener {
	t.mu.Lock()
	defer t.mu.Unlock()
	return slices.SortedFunc(maps.Keys(t.listeners), func(a, b Listener) int {
		return cmp.Compare(t.listeners[a].seq, t.listeners[b].seq) // +checklocksignore
	})
}

func (t *ListenerTracker) add(l Listener) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if tl := t.listeners[l]; tl != nil {
		tl.count++
		return
	}
	t.listeners[l] = &trackedListener{count: 1, seq: t.nextSeq}
	t.nextSeq++
	t.notify()
}

func (t *ListenerTracker) remove(l Listener) {
	t.mu.Lock()
	defer t.mu.Unlock()
	tl := t.listeners[l]
	tl.count--
	if tl.count == 0 {
		delete(t.listeners, l)
		t.notify()
	}
}

func (t *ListenerTracker) notify() {
	select {
	case t.changed <- struct{}{}:
	default:
	}
}

// SetListenerTracker makes t track the listeners of s. It must be called
// before endpoints of s are bound or restored.
func (s *Stack) SetListenerTracker(t *ListenerTracker) {
	s.listenerTracker = t
}

// TrackListener records a new listener and returns a function that removes it.
// It returns nil if s has no listener tracker.
func (s *Stack) TrackListener(l Listener) func() {
	t := s.listenerTracker
	if t == nil {
		return nil
	}
	t.add(l)
	return func() { t.remove(l) }
}
