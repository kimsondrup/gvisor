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
	"fmt"
	"net"
	"net/netip"
	"os"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// inboundBacklog is the backlog of the host listening sockets. The backlog that
// the sandbox chose has no effect here: netgofer accepts a connection, and resets
// it if the sandbox does not accept it within inboundDialTimeout. The kernel
// limits it to net.core.somaxconn. The seccomp filters allow only this value.
const inboundBacklog = 4096

// maxUnsentBytes limits the data in the send buffer of a host TCP socket that
// the kernel did not send yet. Without this limit, a slow peer can read more than
// 1 MiB before the socket takes new data, and the connection looks stalled.
const maxUnsentBytes = 128 << 10

// inboundKeepAliveConfig finds clients that disappeared after about 150 seconds.
// Nothing else shows that for a connection without traffic.
var inboundKeepAliveConfig = net.KeepAliveConfig{
	Enable:   true,
	Idle:     15 * time.Second,
	Interval: 15 * time.Second,
	Count:    9,
}

// limitUnsentBytes applies maxUnsentBytes to a socket. Accepted sockets inherit
// the limit from their listener.
func limitUnsentBytes(fd int) error {
	return os.NewSyscallError("setsockopt", unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, maxUnsentBytes))
}

// hostConnStatus returns the number of bytes that the peer of c acknowledged,
// and whether c failed because the peer reset it or does not respond.
func hostConnStatus(c *net.TCPConn) (acked uint64, failed bool, err error) {
	rc, err := c.SyscallConn()
	if err != nil {
		return 0, false, err
	}
	controlErr := rc.Control(func(fd uintptr) {
		var info *unix.TCPInfo
		if info, err = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO); err != nil {
			return
		}
		acked = info.Bytes_acked
		// A connection that ended normally has no error, and can still have data
		// to read. SO_ERROR also returns temporary errors of open connections.
		if info.State == unix.BPF_TCP_CLOSE {
			var soErr int
			soErr, err = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_ERROR)
			failed = soErr != 0
		}
	})
	if controlErr != nil {
		return 0, false, controlErr
	}
	return acked, failed, err
}

// hostConnClosedWrite returns true if c is closed for writing.
func hostConnClosedWrite(c *net.TCPConn) bool {
	rc, err := c.SyscallConn()
	if err != nil {
		return false
	}
	closed := false
	_ = rc.Control(func(fd uintptr) {
		info, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
		closed = err == nil && info.State != unix.BPF_TCP_ESTABLISHED && info.State != unix.BPF_TCP_CLOSE_WAIT
	})
	return closed
}

// hostSocket is a socket that is bound to an address of the host network.
//
// Package net cannot open or use these sockets, because it makes syscalls that
// the seccomp filters do not allow. It reads files in /proc to listen, and opens
// a netlink socket for each peer with an IPv6 link-local address.
type hostSocket struct {
	f  *os.File
	rc syscall.RawConn
}

func newHostSocket(typ int, a netip.AddrPort) (*hostSocket, error) {
	family := unix.AF_INET
	if a.Addr().Is6() {
		family = unix.AF_INET6
	}
	fd, err := unix.Socket(family, typ|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, os.NewSyscallError("socket", err)
	}
	f, err := newPollableFile(fd, "host socket")
	if err != nil {
		return nil, err
	}
	if err := bindHostSocket(fd, typ, a); err != nil {
		_ = f.Close()
		return nil, err
	}
	rc, err := f.SyscallConn()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return &hostSocket{f: f, rc: rc}, nil
}

// newPollableFile is like os.NewFile, but returns an error if the poller cannot
// watch fd, for example because of fs.epoll.max_user_watches. os.NewFile hides
// this error, and reads then fail at once if there is no data. It takes ownership
// of fd, which must be in non-blocking mode.
func newPollableFile(fd int, name string) (*os.File, error) {
	f := os.NewFile(uintptr(fd), name)
	if err := f.SetDeadline(time.Time{}); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("the poller cannot watch the %s: %w", name, err)
	}
	return f, nil
}

func bindHostSocket(fd, typ int, a netip.AddrPort) error {
	if typ == unix.SOCK_STREAM {
		if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); err != nil {
			return os.NewSyscallError("setsockopt", err)
		}
		if err := limitUnsentBytes(fd); err != nil {
			return err
		}
	}
	if err := unix.Bind(fd, toSockaddr(a)); err != nil {
		return os.NewSyscallError("bind", err)
	}
	if typ == unix.SOCK_STREAM {
		if err := unix.Listen(fd, inboundBacklog); err != nil {
			return os.NewSyscallError("listen", err)
		}
	}
	return nil
}

// Close implements io.Closer.
func (s *hostSocket) Close() error {
	return s.f.Close()
}

// isClosed returns true if Close was called.
func (s *hostSocket) isClosed() bool {
	return s.rc.Control(func(uintptr) {}) != nil
}

// read calls f when s is readable, until f returns something other than EAGAIN and
// EINTR. It returns net.ErrClosed if s is closed or cannot be used anymore.
func (s *hostSocket) read(f func(fd int) error) error {
	var err error
	if closedErr := s.rc.Read(func(fd uintptr) bool {
		for {
			if err = f(int(fd)); err != unix.EINTR {
				return err != unix.EAGAIN
			}
		}
	}); closedErr != nil {
		return net.ErrClosed
	}
	return err
}

// udpHostSocket is a UDP hostSocket.
type udpHostSocket struct {
	*hostSocket
}

// listenUDP returns a socket that receives datagrams for a. It fails while an
// outbound flow of netgofer uses the same port, which the sandbox cannot know.
// Sharing the port with SO_REUSEADDR would also let other processes take it.
func listenUDP(a netip.AddrPort) (*udpHostSocket, error) {
	s, err := newHostSocket(unix.SOCK_DGRAM, a)
	if err != nil {
		return nil, err
	}
	return &udpHostSocket{s}, nil
}

func (s *udpHostSocket) readFrom(b []byte) (int, netip.AddrPort, error) {
	var (
		n    int
		from unix.Sockaddr
	)
	err := s.read(func(fd int) error {
		var err error
		n, from, err = unix.Recvfrom(fd, b, 0)
		return err
	})
	if err != nil {
		return 0, netip.AddrPort{}, err
	}
	return n, fromSockaddr(from), nil
}

// trySendTo sends a datagram. It returns EAGAIN if the socket is full.
func (s *udpHostSocket) trySendTo(b []byte, to netip.AddrPort) error {
	sa := toSockaddr(to)
	var err error
	if closedErr := s.rc.Control(func(fd uintptr) {
		for {
			if err = unix.Sendto(int(fd), b, 0, sa); err != unix.EINTR {
				return
			}
		}
	}); closedErr != nil {
		return net.ErrClosed
	}
	return err
}

// tcpHostListener is a listening TCP hostSocket.
type tcpHostListener struct {
	*hostSocket
}

func listenTCP(a netip.AddrPort) (*tcpHostListener, error) {
	s, err := newHostSocket(unix.SOCK_STREAM, a)
	if err != nil {
		return nil, err
	}
	return &tcpHostListener{s}, nil
}

// accept returns the next connection and the address of its client. It rejects
// clients with IPv6 link-local addresses, which net.TCPConn cannot handle here.
// It returns net.ErrClosed if l does not listen anymore.
func (l *tcpHostListener) accept() (*net.TCPConn, netip.AddrPort, error) {
	var (
		fd     int
		client netip.AddrPort
	)
	for {
		var from unix.Sockaddr
		if err := l.read(func(listenFD int) error {
			var err error
			fd, from, err = unix.Accept4(listenFD, unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC)
			if err == unix.EINVAL {
				// The host ended the listening state, for example with "ss --kill".
				return net.ErrClosed
			}
			return err
		}); err != nil {
			return nil, netip.AddrPort{}, err
		}
		client = fromSockaddr(from)
		if client.Addr().Is4() || !client.Addr().IsLinkLocalUnicast() {
			break
		}
		resetOnClose(fd)
		_ = unix.Close(fd)
	}
	f := os.NewFile(uintptr(fd), "host connection")
	// net.FileConn uses a copy of f.
	defer f.Close()
	c, err := net.FileConn(f)
	if err != nil {
		// The copy needs another FD, so this fails if there are none left.
		resetOnClose(fd)
		return nil, netip.AddrPort{}, err
	}
	tc := c.(*net.TCPConn)
	if err := tc.SetKeepAliveConfig(inboundKeepAliveConfig); err != nil {
		resetHostConn(tc)
		return nil, netip.AddrPort{}, err
	}
	return tc, client, nil
}

// resetOnClose makes the client see a reset and not a normal end when fd is
// closed.
func resetOnClose(fd int) {
	_ = unix.SetsockoptLinger(fd, unix.SOL_SOCKET, unix.SO_LINGER, &unix.Linger{Onoff: 1})
}

func toSockaddr(a netip.AddrPort) unix.Sockaddr {
	if a.Addr().Is4() {
		return &unix.SockaddrInet4{Port: int(a.Port()), Addr: a.Addr().As4()}
	}
	return &unix.SockaddrInet6{Port: int(a.Port()), Addr: a.Addr().As16()}
}

// fromSockaddr converts sa without the zone of link-local addresses.
func fromSockaddr(sa unix.Sockaddr) netip.AddrPort {
	switch sa := sa.(type) {
	case *unix.SockaddrInet4:
		return netip.AddrPortFrom(netip.AddrFrom4(sa.Addr), uint16(sa.Port))
	case *unix.SockaddrInet6:
		return netip.AddrPortFrom(netip.AddrFrom16(sa.Addr), uint16(sa.Port))
	default:
		return netip.AddrPort{}
	}
}
