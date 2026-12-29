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

package netparity_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// caseTimeout limits how long one side of a case can wait for the other one.
const caseTimeout = 10 * time.Second

// side is what one side of a case knows.
type side struct {
	// addr is the address of the server.
	addr netip.AddrPort
	// peer is the address of the other side.
	peer netip.Addr
	// ready must be called when the server can accept clients.
	ready func()
}

// packets are the packets that the kernel sends to end or refuse a connection.
type packets struct {
	Resets, ICMPErrors bool
}

// udpNetwork returns the network for a socket without an address.
func (s side) udpNetwork() string {
	if s.addr.Addr().Is6() {
		return "udp6"
	}
	return "udp4"
}

// testCase is a small client and server. Both return what the application saw. An
// error means that the case itself did not work.
type testCase struct {
	name string
	// server is nil if nothing listens on the address.
	server func(side) (string, error)
	client func(side) (string, error)
	// wantServer and wantClient are the results on Linux.
	wantServer, wantClient string
	// onlyClient is true if the server must be on Linux.
	onlyClient bool
	// onlyServer is true if the client must be on Linux.
	onlyServer bool
	// twoServers is true if there is also a server on secondAddr.
	twoServers bool
	// exits is true if the application exits after the case, so that its sandbox ends.
	exits bool
	// serverSends and clientSends are what the network stack of that side must send.
	// The test checks this with its counters, so that a case does not pass only because
	// nothing happened.
	serverSends, clientSends packets
}

// testCases are the cases of all environments. Some of them use the idea of a test of
// another project, which the comment names. The code is not from there.
var testCases = []testCase{

	{
		name: "tcp/server closes first",
		server: tcpServer(func(_ side, c *net.TCPConn) string {
			return errString(writeData(c, 1<<20))
		}),
		client: tcpClient(func(_ side, c *net.TCPConn) string {
			got := readAll(c)
			return got + ", then " + pollString(c)
		}),
		wantServer: "ok",
		wantClient: "all 1048576 bytes, then EOF, then IN OUT RDHUP",
	},
	{
		// The server only answers after the client ended its side.
		name: "tcp/half close",
		server: tcpServer(func(_ side, c *net.TCPConn) string {
			got := readAll(c)
			if err := writeData(c, 1<<20); err != nil {
				return "write: " + errString(err)
			}
			return got
		}),
		client: tcpClient(func(_ side, c *net.TCPConn) string {
			if err := errors.Join(writeData(c, 1000), c.CloseWrite()); err != nil {
				return "write: " + errString(err)
			}
			return readAll(c)
		}),
		wantServer: "all 1000 bytes, then EOF",
		wantClient: "all 1048576 bytes, then EOF",
	},
	{
		// The client sends after the server ended its side.
		// Inspired by test_host_half_close of vpnkit.
		name: "tcp/server half close",
		server: tcpServer(func(_ side, c *net.TCPConn) string {
			if err := c.CloseWrite(); err != nil {
				return "CloseWrite: " + errString(err)
			}
			return readAll(c)
		}),
		client: tcpClient(func(_ side, c *net.TCPConn) string {
			got := readAll(c)
			if err := writeData(c, 1<<20); err != nil {
				return "write: " + errString(err)
			}
			return got
		}),
		wantServer: "all 1048576 bytes, then EOF",
		wantClient: "all 0 bytes, then EOF",
	},
	{
		// Inspired by mptcp_connect.sh of the Linux selftests.
		name: "tcp/both directions at once",
		server: tcpServer(func(_ side, c *net.TCPConn) string {
			return exchange(c, 16<<20)
		}),
		client: tcpClient(func(_ side, c *net.TCPConn) string {
			return exchange(c, 16<<20)
		}),
		wantServer: "all 16777216 bytes, then EOF",
		wantClient: "all 16777216 bytes, then EOF",
	},
	{
		// The data does not fit in the buffers, and the client is already gone when
		// the server reads it.
		name: "tcp/slow reader",
		server: tcpServer(func(_ side, c *net.TCPConn) string {
			time.Sleep(500 * time.Millisecond)
			return readAll(c)
		}),
		client: tcpClient(func(_ side, c *net.TCPConn) string {
			return errString(writeData(c, 16<<20))
		}),
		wantServer: "all 16777216 bytes, then EOF",
		wantClient: "ok",
	},

	{
		name:        "tcp/server resets",
		serverSends: packets{Resets: true},
		server: tcpServer(func(_ side, c *net.TCPConn) string {
			got := readN(c, 1)
			reset(c)
			return got
		}),
		client: tcpClient(func(_ side, c *net.TCPConn) string {
			if err := writeData(c, 1); err != nil {
				return "write: " + errString(err)
			}
			waitFor(c, unix.POLLIN, caseTimeout)
			events := pollString(c)
			return events + ", then " + readAll(c)
		}),
		wantServer: "1 bytes",
		wantClient: "IN OUT RDHUP ERR HUP, then 0 bytes, then connection reset by peer",
	},
	{
		name:        "tcp/client resets",
		clientSends: packets{Resets: true},
		server: tcpServer(func(_ side, c *net.TCPConn) string {
			if err := writeData(c, 1); err != nil {
				return "write: " + errString(err)
			}
			return readAll(c)
		}),
		client: tcpClient(func(_ side, c *net.TCPConn) string {
			got := readN(c, 1)
			reset(c)
			return got
		}),
		wantServer: "0 bytes, then connection reset by peer",
		wantClient: "1 bytes",
	},
	{
		// Inspired by tcp_close_reset_client_after_shutdown of libuv.
		name:        "tcp/client resets after half close",
		clientSends: packets{Resets: true},
		server: tcpServer(func(_ side, c *net.TCPConn) string {
			got := readAll(c)
			if err := writeData(c, 1); err != nil {
				return "write: " + errString(err)
			}
			if !waitFor(c, unix.POLLHUP, 3*time.Second) {
				return got + ", then poll did not return, now it has " + pollString(c)
			}
			return got + ", then " + pollString(c)
		}),
		client: tcpClient(func(_ side, c *net.TCPConn) string {
			if err := c.CloseWrite(); err != nil {
				return "CloseWrite: " + errString(err)
			}
			got := readN(c, 1)
			reset(c)
			return got
		}),
		wantServer: "all 0 bytes, then EOF, then IN OUT RDHUP ERR HUP",
		wantClient: "1 bytes",
	},
	{
		// The first write after the server closed the connection works, and a later
		// one fails.
		// Inspired by tcp_write_to_half_open_connection of libuv.
		name:        "tcp/write after the server closed",
		serverSends: packets{Resets: true},
		server: tcpServer(func(_ side, c *net.TCPConn) string {
			return "closed"
		}),
		client: tcpClient(func(_ side, c *net.TCPConn) string {
			got := readAll(c)
			if err := writeData(c, 1); err != nil {
				return "write: " + errString(err)
			}
			return got + ", then " + writeUntilError(c)
		}),
		wantServer: "closed",
		wantClient: "all 0 bytes, then EOF, then broken pipe",
	},
	{
		// The server never accepts the connection.
		// Inspired by the syscall test TCPListenClose.
		name:        "tcp/listener closes",
		serverSends: packets{Resets: true},
		server: func(s side) (string, error) {
			l, err := listenTCP(s.addr)
			if err != nil {
				return "", err
			}
			s.ready()
			if !waitFor(l, unix.POLLIN, caseTimeout) {
				return "no connection", l.Close()
			}
			// The connection exists here a moment before the client knows it.
			time.Sleep(pause)
			return "closed", l.Close()
		},
		client: tcpClient(func(_ side, c *net.TCPConn) string {
			return readAll(c)
		}),
		wantServer: "closed",
		wantClient: "0 bytes, then connection reset by peer",
	},
	{
		// Closing a socket with data that nobody read resets the connection.
		name:        "tcp/server closes with unread data",
		serverSends: packets{Resets: true},
		server: tcpServer(func(_ side, c *net.TCPConn) string {
			return readN(c, 1)
		}),
		client: tcpClient(func(_ side, c *net.TCPConn) string {
			if err := writeData(c, 1000); err != nil {
				return "write: " + errString(err)
			}
			return readAll(c)
		}),
		wantServer: "1 bytes",
		wantClient: "0 bytes, then connection reset by peer",
	},
	{
		name:        "tcp/server closes while the client sends",
		serverSends: packets{Resets: true},
		server: tcpServer(func(_ side, c *net.TCPConn) string {
			return readN(c, 1000)
		}),
		client: tcpClient(func(_ side, c *net.TCPConn) string {
			// The error depends on when the reset arrives.
			if err := writeData(c, 64<<20); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
				return "write: " + errString(err)
			}
			return "write failed"
		}),
		wantServer: "1000 bytes",
		wantClient: "write failed",
	},
	{
		// The client still gets the data that arrived before the reset.
		name:        "tcp/server resets after data",
		serverSends: packets{Resets: true},
		server: tcpServer(func(_ side, c *net.TCPConn) string {
			err := writeData(c, 1000)
			time.Sleep(pause)
			reset(c)
			return errString(err)
		}),
		client: tcpClient(func(_ side, c *net.TCPConn) string {
			// Not in one call, because "tcp/wait for the end" tests that.
			for start := time.Now(); !waitFor(c, unix.POLLRDHUP, 10*time.Millisecond) && time.Since(start) < caseTimeout; {
			}
			return readAll(c)
		}),
		wantServer: "ok",
		wantClient: "1000 bytes, then connection reset by peer",
	},
	{
		// Inspired by tcp_close_reset_accepted_after_shutdown of libuv.
		name:        "tcp/server resets after the client half closed",
		serverSends: packets{Resets: true},
		server: tcpServer(func(_ side, c *net.TCPConn) string {
			got := readAll(c)
			reset(c)
			return got
		}),
		client: tcpClient(func(_ side, c *net.TCPConn) string {
			if err := errors.Join(writeData(c, 1000), c.CloseWrite()); err != nil {
				return "write: " + errString(err)
			}
			return readAll(c)
		}),
		wantServer: "all 1000 bytes, then EOF",
		wantClient: "0 bytes, then connection reset by peer",
	},
	{
		// The client is already gone when the server accepts the connection.
		// Inspired by AcceptAfterReset of Fuchsia.
		name:        "tcp/client resets before accept",
		clientSends: packets{Resets: true},
		server: func(s side) (string, error) {
			l, err := listenTCP(s.addr)
			if err != nil {
				return "", err
			}
			defer l.Close()
			s.ready()
			if !waitFor(l, unix.POLLIN, caseTimeout) {
				return "no connection", nil
			}
			time.Sleep(pause)
			l.SetDeadline(time.Now().Add(2 * time.Second))
			c, err := l.AcceptTCP()
			if err != nil {
				return "accept: " + errString(err), nil
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(2 * time.Second))
			return readAll(c), nil
		},
		client: tcpClient(func(_ side, c *net.TCPConn) string {
			reset(c)
			return "reset"
		}),
		wantServer: "0 bytes, then connection reset by peer",
		wantClient: "reset",
	},
	{
		// Ending the own side is not a reset, also if there is unread data.
		// Inspired by the syscall test FINSentOnShutdownWrWithUnreadData.
		name: "tcp/half close with unread data",
		server: tcpServer(func(_ side, c *net.TCPConn) string {
			if err := writeData(c, 1000); err != nil {
				return "write: " + errString(err)
			}
			return readAll(c)
		}),
		client: tcpClient(func(_ side, c *net.TCPConn) string {
			waitFor(c, unix.POLLIN, caseTimeout)
			if err := c.CloseWrite(); err != nil {
				return "CloseWrite: " + errString(err)
			}
			time.Sleep(pause)
			return readAll(c)
		}),
		wantServer: "all 0 bytes, then EOF",
		wantClient: "all 1000 bytes, then EOF",
	},
	{
		// SHUT_RD does not affect the other direction.
		// Inspired by gtests/net/tcp/shutdown/shutdown-rd-close.pkt of packetdrill.
		name: "tcp/client stops reading",
		server: tcpServer(func(_ side, c *net.TCPConn) string {
			return readAll(c)
		}),
		client: tcpClient(func(_ side, c *net.TCPConn) string {
			if err := c.CloseRead(); err != nil {
				return "CloseRead: " + errString(err)
			}
			got := readAll(c)
			if err := writeData(c, 1000); err != nil {
				return "write: " + errString(err)
			}
			return got
		}),
		wantServer: "all 1000 bytes, then EOF",
		wantClient: "all 0 bytes, then EOF",
	},
	{
		// The client can only send a limited amount while the server does not read,
		// and no data is lost.
		// Inspired by the syscall test NonblockingLargeSend.
		name: "tcp/server does not read",
		server: tcpServer(func(_ side, c *net.TCPConn) string {
			time.Sleep(3 * time.Second)
			b, err := io.ReadAll(c)
			if err != nil {
				return "read: " + errString(err)
			}
			// The client sends the amount last.
			n := len(b) - 8
			if n < 0 || binary.BigEndian.Uint64(b[n:]) != uint64(n) {
				return "data is missing"
			}
			if err := checkData(b[:n]); err != nil {
				return err.Error()
			}
			return "all data"
		}),
		client: func(s side) (string, error) {
			// This takes a moment, so do it before the server starts to wait.
			data := testData(256 << 20)
			return tcpClient(func(_ side, c *net.TCPConn) string {
				c.SetWriteDeadline(time.Now().Add(2 * time.Second))
				n, err := c.Write(data)
				if n == 0 {
					return "nothing sent: " + errString(err)
				}
				c.SetWriteDeadline(time.Now().Add(caseTimeout))
				if _, err := c.Write(binary.BigEndian.AppendUint64(nil, uint64(n))); err != nil {
					return "second write: " + errString(err)
				}
				return errString(err)
			})(s)
		},
		wantServer: "all data",
		wantClient: "timeout",
	},

	{
		// The client has connected, or it sees the reset. It must not look as if
		// nothing listens on the port.
		name:        "tcp/server resets right after accept",
		serverSends: packets{Resets: true},
		server: func(s side) (string, error) {
			l, err := listenTCP(s.addr)
			if err != nil {
				return "", err
			}
			defer l.Close()
			s.ready()
			l.SetDeadline(time.Now().Add(caseTimeout))
			for i := range resetConns {
				c, err := l.AcceptTCP()
				if i > 0 && errors.Is(err, os.ErrDeadlineExceeded) {
					// The client reports the connections that did not work.
					break
				}
				if err != nil {
					return fmt.Sprintf("connection %d: %s", i+1, errString(err)), nil
				}
				reset(c)
			}
			return "ok", nil
		},
		client: func(s side) (string, error) {
			result := "ok"
			for range resetConns {
				c, err := dialTCP(s)
				if err == nil {
					c.Close()
				} else if !errors.Is(err, unix.ECONNRESET) {
					result = "connect: " + errString(err)
				}
			}
			return result, nil
		},
		wantServer: "ok",
		wantClient: "ok",
	},
	{
		// The client only waits for the end of the connection, not for data.
		name: "tcp/wait for the end",
		server: tcpServer(func(_ side, c *net.TCPConn) string {
			got := readN(c, 1)
			if err := c.CloseWrite(); err != nil {
				return "CloseWrite: " + errString(err)
			}
			return got + ", then " + readAll(c)
		}),
		client: tcpClient(func(_ side, c *net.TCPConn) string {
			if err := writeData(c, 1); err != nil {
				return "write: " + errString(err)
			}
			if !waitFor(c, unix.POLLRDHUP, 3*time.Second) {
				return "poll did not return, now it has " + pollString(c)
			}
			return pollString(c)
		}),
		wantServer: "1 bytes, then all 0 bytes, then EOF",
		wantClient: "IN OUT RDHUP",
	},
	{
		// The server closes first, so its side stays in TIME-WAIT. A new connection from
		// the same port still works. Inspired by test_session_outlives_time_wait of
		// hev-socks5-tunnel.
		name: "tcp/connect again from the same port",
		server: func(s side) (string, error) {
			l, err := listenTCP(s.addr)
			if err != nil {
				return "", err
			}
			defer l.Close()
			s.ready()
			l.SetDeadline(time.Now().Add(5 * time.Second))
			for i := range 2 {
				c, err := l.AcceptTCP()
				if err != nil {
					return fmt.Sprintf("connection %d: %s", i+1, errString(err)), nil
				}
				c.Close()
			}
			return "2 connections", nil
		},
		client: func(s side) (string, error) {
			d := net.Dialer{Timeout: 3 * time.Second, Control: func(_, _ string, c syscall.RawConn) error {
				return control(c, func(fd int) error {
					return unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
				})
			}}
			for i := range 2 {
				c, err := d.Dial("tcp", s.addr.String())
				if err != nil {
					return fmt.Sprintf("connection %d: %s", i+1, errString(err)), nil
				}
				c.SetDeadline(time.Now().Add(caseTimeout))
				got := readAll(c.(*net.TCPConn))
				d.LocalAddr = c.LocalAddr()
				c.Close()
				if got != "all 0 bytes, then EOF" {
					return got, nil
				}
				time.Sleep(pause)
			}
			return "2 connections", nil
		},
		wantServer: "2 connections",
		wantClient: "2 connections",
	},
	{
		// The first packet of the client is lost, and the client stops before it sends
		// it again. Inspired by test_close_before_upstream_ready of hev-socks5-tunnel.
		name: "tcp/client gives up while connecting",
		server: func(s side) (string, error) {
			l, err := listenTCP(s.addr)
			if err != nil {
				return "", err
			}
			defer l.Close()
			if err := dropPackets("-A", s.addr); err != nil {
				return "", err
			}
			s.ready()
			time.Sleep(2 * pause)
			if err := dropPackets("-D", s.addr); err != nil {
				return "", err
			}
			l.SetDeadline(time.Now().Add(3 * time.Second))
			c, err := l.AcceptTCP()
			if errors.Is(err, os.ErrDeadlineExceeded) {
				return "no connection", nil
			}
			if err != nil {
				return "accept: " + errString(err), nil
			}
			c.Close()
			return "a connection that nobody wants", nil
		},
		client: func(s side) (string, error) {
			c, err := net.DialTimeout("tcp", s.addr.String(), 200*time.Millisecond)
			if err == nil {
				c.Close()
			}
			return errString(err), nil
		},
		wantServer: "no connection",
		wantClient: "timeout",
		onlyClient: true,
	},
	{
		// Each exchange uses a new socket, like DNS queries. Closed sockets must not
		// affect new connections. This has its own sandbox, because it can use up the
		// connections of netgofer. Inspired by test_new_released of hev-socks5-tunnel.
		name:  "udp/many exchanges, then tcp",
		exits: true,
		server: func(s side) (string, error) {
			l, err := listenTCP(s.addr)
			if err != nil {
				return "", err
			}
			defer l.Close()
			u, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(s.addr))
			if err != nil {
				return "", err
			}
			go func() {
				for b := make([]byte, 100); ; {
					n, client, err := u.ReadFromUDPAddrPort(b)
					if err != nil {
						return
					}
					u.WriteToUDPAddrPort(b[:n], client)
				}
			}()
			defer u.Close()
			s.ready()
			l.SetDeadline(time.Now().Add(caseTimeout))
			c, err := l.AcceptTCP()
			if err != nil {
				return "accept: " + errString(err), nil
			}
			return "connection", c.Close()
		},
		client: func(s side) (string, error) {
			start := time.Now()
			result := "all answers"
			for i := 0; i < 5000; i++ {
				c, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(s.addr))
				if err != nil {
					return "", err
				}
				timeout := time.Second
				if i == 0 {
					// The first answer on a new network can take more than a second.
					timeout = 3 * time.Second
				}
				c.SetDeadline(time.Now().Add(timeout))
				_, err = ask(c, false)
				c.Close()
				if i == 0 && errors.Is(err, os.ErrDeadlineExceeded) && time.Now().Before(start.Add(caseTimeout/2)) {
					// Linux can lose the first datagram on a new network.
					i--
					continue
				}
				if err != nil {
					result = "UDP: " + errString(err)
					if errors.Is(err, os.ErrDeadlineExceeded) {
						result += fmt.Sprintf(" after %d answers", i)
					}
					break
				}
			}
			c, err := dialTCP(s)
			if err == nil {
				c.Close()
			}
			return result + ", then TCP: " + errString(err), nil
		},
		wantServer: "connection",
		wantClient: "all answers, then TCP: ok",
		onlyClient: true,
	},
	{
		// The last program in the sandbox exits when it has sent its data.
		name:  "tcp/client exits after sending",
		exits: true,
		server: tcpServer(func(_ side, c *net.TCPConn) string {
			return allOrMissing(c)
		}),
		client: tcpClient(func(_ side, c *net.TCPConn) string {
			return errString(writeData(c, exitData))
		}),
		wantServer: "all data",
		wantClient: "ok",
		onlyClient: true,
	},
	{
		name:  "tcp/server exits after sending",
		exits: true,
		server: tcpServer(func(_ side, c *net.TCPConn) string {
			return errString(writeData(c, exitData))
		}),
		client: tcpClient(func(_ side, c *net.TCPConn) string {
			return allOrMissing(c)
		}),
		wantServer: "ok",
		wantClient: "all data",
		onlyServer: true,
	},
	{
		// A firewall rule next to the server drops the packets of the client.
		name:       "tcp/server drops connections",
		onlyServer: true,
		server: func(s side) (string, error) {
			// Without its listener, the server refuses the client when the rule is gone.
			if err := dropPackets("-A", s.addr); err != nil {
				return "", err
			}
			defer dropPackets("-D", s.addr)
			l, err := listenTCP(s.addr)
			if err != nil {
				return "", err
			}
			defer l.Close()
			s.ready()
			l.SetDeadline(time.Now().Add(3 * time.Second))
			if c, err := l.AcceptTCP(); err == nil {
				return "connection", c.Close()
			}
			return "no connection", nil
		},
		client: func(s side) (string, error) {
			c, err := net.DialTimeout("tcp", s.addr.String(), 2*time.Second)
			if err != nil {
				return errString(err), nil
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(caseTimeout))
			_, err = c.Read(make([]byte, 1))
			return "connected, then " + errString(err), nil
		},
		wantServer: "no connection",
		wantClient: "timeout",
	},
	{
		name:        "tcp/no listener",
		serverSends: packets{Resets: true},
		client: func(s side) (string, error) {
			c, err := net.DialTimeout("tcp", s.addr.String(), caseTimeout)
			if err == nil {
				defer c.Close()
				return "connected, then " + readAll(c.(*net.TCPConn)), nil
			}
			return errString(err), nil
		},
		wantClient: "connection refused",
	},
	{
		// Nobody has the address.
		name: "tcp/no such host",
		client: func(s side) (string, error) {
			b := s.addr.Addr().AsSlice()
			b[len(b)-1] = 99
			addr, _ := netip.AddrFromSlice(b)
			c, err := net.DialTimeout("tcp", netip.AddrPortFrom(addr, s.addr.Port()).String(), caseTimeout)
			if err == nil {
				c.Close()
			}
			return errString(err), nil
		},
		wantClient: "no route to host",
		onlyClient: true,
	},
	{
		// A firewall on the way rejects the connection.
		// Inspired by fcnal-test.sh of the Linux selftests.
		name: "tcp/host unreachable",
		client: func(s side) (string, error) {
			c, err := net.DialTimeout("tcp", netip.AddrPortFrom(s.addr.Addr(), rejectedPort).String(), caseTimeout)
			if err == nil {
				c.Close()
			}
			return errString(err), nil
		},
		wantClient:  "no route to host",
		onlyClient:  true,
		serverSends: packets{ICMPErrors: true},
	},
	{
		// The server is gone without a FIN or a reset.
		name: "tcp/server vanishes",
		server: tcpServer(func(s side, c *net.TCPConn) string {
			got := readN(c, 1)
			if err := dropPackets("-A", s.addr); err != nil {
				return err.Error()
			}
			if err := writeData(c, 1); err != nil {
				return "write: " + errString(err)
			}
			// Do not send a FIN before the client has a result.
			time.Sleep(5 * time.Second)
			return got
		}),
		client: tcpClient(func(_ side, c *net.TCPConn) string {
			raw, err := c.SyscallConn()
			if err != nil {
				return errString(err)
			}
			if err := control(raw, func(fd int) error {
				return unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_USER_TIMEOUT, 1000)
			}); err != nil {
				return errString(err)
			}
			if err := writeData(c, 1); err != nil {
				return "write: " + errString(err)
			}
			if got := readN(c, 1); got != "1 bytes" {
				return got
			}
			if err := writeData(c, 1); err != nil {
				return "second write: " + errString(err)
			}
			c.SetReadDeadline(time.Now().Add(4 * time.Second))
			return readAll(c)
		}),
		wantServer: "1 bytes",
		wantClient: "0 bytes, then connection timed out",
		onlyClient: true,
	},
	{
		name: "tcp/addresses",
		server: tcpServer(func(s side, c *net.TCPConn) string {
			// Tell the client which address it has here.
			remote := c.RemoteAddr().(*net.TCPAddr).AddrPort()
			if _, err := c.Write([]byte(remote.String())); err != nil {
				return "write: " + errString(err)
			}
			return addrString(remote.Addr(), s.peer)
		}),
		client: tcpClient(func(s side, c *net.TCPConn) string {
			b, err := io.ReadAll(c)
			if err != nil {
				return "read: " + errString(err)
			}
			port := "the server sees another port"
			if string(b) == c.LocalAddr().String() {
				port = "the server sees the same port"
			}
			return addrString(c.RemoteAddr().(*net.TCPAddr).AddrPort().Addr(), s.peer) + ", " + port
		}),
		wantServer: "the address of the peer",
		wantClient: "the address of the peer, the server sees the same port",
	},
	{
		// Each connection gets its own data back.
		name:       "tcp/many connections",
		server:     manyServer,
		client:     manyClient,
		wantServer: "100 connections",
		wantClient: "100 of 100 connections ok",
	},
	{
		name: "udp/addresses",
		server: udpServer(func(s side, c *net.UDPConn, first []byte, client netip.AddrPort) string {
			if _, err := c.WriteToUDPAddrPort([]byte(client.String()), client); err != nil {
				return "write: " + errString(err)
			}
			return addrString(client.Addr(), s.peer)
		}),
		client: udpClient(func(_ side, c *net.UDPConn, answer []byte) string {
			if string(answer) == c.LocalAddr().String() {
				return "the server sees the same port"
			}
			return "the server sees another port"
		}),
		wantServer: "the address of the peer",
		wantClient: "the server sees the same port",
	},
	{
		// Datagrams keep their sizes and their order.
		name: "udp/sizes",
		server: udpServer(func(_ side, c *net.UDPConn, _ []byte, client netip.AddrPort) string {
			for _, n := range udpSizes {
				if _, err := c.WriteToUDPAddrPort(testData(n), client); err != nil {
					return "write: " + errString(err)
				}
			}
			var got []int
			for range udpSizes {
				b := make([]byte, 2000)
				n, _, err := c.ReadFromUDPAddrPort(b)
				if err != nil {
					return fmt.Sprintf("%v, then %s", got, errString(err))
				}
				if err := checkData(b[:n]); err != nil {
					return err.Error()
				}
				got = append(got, n)
			}
			return fmt.Sprint(got)
		}),
		client: udpClient(func(_ side, c *net.UDPConn, answer []byte) string {
			got := []int{len(answer)}
			for range udpSizes[1:] {
				b := make([]byte, 2000)
				n, err := c.Read(b)
				if err != nil {
					return fmt.Sprintf("%v, then %s", got, errString(err))
				}
				if err := checkData(b[:n]); err != nil {
					return err.Error()
				}
				got = append(got, n)
			}
			for _, n := range udpSizes {
				if _, err := c.Write(testData(n)); err != nil {
					return "write: " + errString(err)
				}
			}
			return fmt.Sprint(got)
		}),
		wantServer: "[1 0 1400 2]",
		wantClient: "[1 0 1400 2]",
	},

	{
		// The client keeps its socket while the server starts again.
		// Inspired by TestUDPWriteError of docker-proxy.
		name: "udp/server restarts",
		server: func(s side) (string, error) {
			var clients [2]netip.AddrPort
			for i := range clients {
				c, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(s.addr))
				if err != nil {
					return "", err
				}
				c.SetDeadline(time.Now().Add(caseTimeout))
				if i == 0 {
					s.ready()
				}
				if _, clients[i], err = c.ReadFromUDPAddrPort(make([]byte, 100)); err == nil {
					_, err = c.WriteToUDPAddrPort([]byte("answer"), clients[i])
				}
				c.Close()
				if err != nil {
					return fmt.Sprintf("start %d: %s", i+1, errString(err)), nil
				}
			}
			return portString(clients[0], clients[1]), nil
		},
		client: udpClient(func(_ side, c *net.UDPConn, answer []byte) string {
			// The first server can still get a datagram before it closes its socket, so
			// send until there is an answer.
			for deadline := time.Now().Add(caseTimeout); ; {
				c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
				second, err := ask(c, true)
				if err == nil {
					return string(answer) + ", " + string(second)
				}
				if time.Now().After(deadline) {
					return "second answer: " + errString(err)
				}
			}
		}),
		wantServer: "same client port",
		wantClient: "answer, answer",
	},
	{
		// The client talks to two servers with one socket.
		// Inspired by the syscall test SendToAddressOtherThanConnected.
		name:       "udp/two servers",
		twoServers: true,
		server: func(s side) (string, error) {
			var conns [2]*net.UDPConn
			for i := range conns {
				var err error
				if conns[i], err = net.ListenUDP("udp", net.UDPAddrFromAddrPort(secondAddr(s.addr, i))); err != nil {
					return "", err
				}
				defer conns[i].Close()
				conns[i].SetDeadline(time.Now().Add(caseTimeout))
			}
			s.ready()
			var clients [2]netip.AddrPort
			for i, c := range conns {
				var err error
				if _, clients[i], err = c.ReadFromUDPAddrPort(make([]byte, 100)); err != nil {
					return fmt.Sprintf("server %d: %s", i+1, errString(err)), nil
				}
				if _, err := c.WriteToUDPAddrPort([]byte{byte('1' + i)}, clients[i]); err != nil {
					return "write: " + errString(err), nil
				}
			}
			return portString(clients[0], clients[1]), nil
		},
		client: func(s side) (string, error) {
			c, err := net.ListenUDP(s.udpNetwork(), nil)
			if err != nil {
				return "", err
			}
			defer c.Close()
			var got []string
			for i := range 2 {
				server, b := secondAddr(s.addr, i), make([]byte, 100)
				if _, err := c.WriteToUDPAddrPort([]byte("hello"), server); err != nil {
					return "write: " + errString(err), nil
				}
				c.SetReadDeadline(time.Now().Add(caseTimeout))
				n, from, err := c.ReadFromUDPAddrPort(b)
				if err != nil {
					return fmt.Sprintf("server %d: %s", i+1, errString(err)), nil
				}
				if netip.AddrPortFrom(from.Addr().Unmap(), from.Port()) != server {
					return "answer from another address", nil
				}
				got = append(got, string(b[:n]))
			}
			return fmt.Sprint(got), nil
		},
		wantServer: "same client port",
		wantClient: "[1 2]",
	},
	{
		// The first answer arrives after the client closed its socket. A new socket with
		// the same port still works.
		name: "udp/same port after a late answer",
		server: func(s side) (string, error) {
			u, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(s.addr))
			if err != nil {
				return "", err
			}
			defer u.Close()
			s.ready()
			u.SetDeadline(time.Now().Add(caseTimeout / 2))
			for i := range 2 {
				b := make([]byte, 100)
				n, client, err := u.ReadFromUDPAddrPort(b)
				if err != nil {
					return fmt.Sprintf("question %d: %s", i+1, errString(err)), nil
				}
				if i == 0 {
					time.Sleep(pause)
				}
				if _, err := u.WriteToUDPAddrPort(b[:n], client); err != nil {
					return "write: " + errString(err), nil
				}
			}
			return "2 questions", nil
		},
		client: func(s side) (string, error) {
			d := net.Dialer{}
			c, err := d.Dial("udp", s.addr.String())
			if err != nil {
				return "", err
			}
			d.LocalAddr = c.LocalAddr()
			_, err = c.Write([]byte("hello"))
			c.Close()
			if err != nil {
				return "", err
			}
			time.Sleep(3 * pause)
			if c, err = d.Dial("udp", s.addr.String()); err != nil {
				return "", err
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(caseTimeout / 2))
			if _, err := ask(c.(*net.UDPConn), false); err != nil {
				return errString(err), nil
			}
			return "answer", nil
		},
		wantServer: "2 questions",
		wantClient: "answer",
	},
	{
		// The error is reported once, and the socket still works.
		name:        "udp/no listener",
		serverSends: packets{ICMPErrors: true},
		client: func(s side) (string, error) {
			c, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(s.addr))
			if err != nil {
				return "", err
			}
			defer c.Close()
			var got []string
			if _, err := c.Write([]byte("x")); err != nil {
				return "", err
			}
			for range 2 {
				c.SetReadDeadline(time.Now().Add(time.Second))
				_, err := c.Read(make([]byte, 1))
				got = append(got, errString(err))
			}
			return strings.Join(got, ", "), nil
		},
		wantClient: "connection refused, timeout",
	},

	{
		// Two sockets with SO_REUSEPORT have the same address, port and peer. Which of
		// them gets a datagram is not defined, but none is lost.
		name: "udp/two sockets with the same peer",
		server: udpServer(func(_ side, c *net.UDPConn, _ []byte, client netip.AddrPort) string {
			for i := range byte(10) {
				if _, err := c.WriteToUDPAddrPort([]byte{i}, client); err != nil {
					return "write: " + errString(err)
				}
			}
			return "ok"
		}),
		client: func(s side) (string, error) {
			var conns []*net.UDPConn
			var local *net.UDPAddr
			for i := range 2 {
				d := net.Dialer{Control: func(_, _ string, c syscall.RawConn) error {
					return control(c, func(fd int) error {
						return unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
					})
				}}
				if local != nil {
					d.LocalAddr = local
				}
				c, err := d.Dial("udp", s.addr.String())
				if err != nil {
					if i > 0 {
						// The server still waits for a datagram.
						conns[0].Write([]byte("hello"))
					}
					return fmt.Sprintf("socket %d: %s", i+1, errString(err)), nil
				}
				defer c.Close()
				conns = append(conns, c.(*net.UDPConn))
				local = c.LocalAddr().(*net.UDPAddr)
			}
			if _, err := conns[0].Write([]byte("hello")); err != nil {
				return "write: " + errString(err), nil
			}
			got := 0
			for deadline := time.Now().Add(3 * time.Second); got < 10 && time.Now().Before(deadline); {
				for _, c := range conns {
					c.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
					if _, err := c.Read(make([]byte, 1)); err == nil {
						got++
					}
				}
			}
			return fmt.Sprintf("%d datagrams", got), nil
		},
		wantServer: "ok",
		wantClient: "10 datagrams",
	},
	{
		// The socket connects to the same peer again and again, and must not lose a
		// datagram.
		name: "udp/receive while connecting again",
		server: udpServer(func(_ side, c *net.UDPConn, first []byte, client netip.AddrPort) string {
			for b := first; string(b) != "end"; {
				if _, err := c.WriteToUDPAddrPort(b, client); err != nil {
					return "write: " + errString(err)
				}
				b = make([]byte, 100)
				c.SetDeadline(time.Now().Add(caseTimeout))
				n, _, err := c.ReadFromUDPAddrPort(b)
				if err != nil {
					return "read: " + errString(err)
				}
				b = b[:n]
			}
			return "ok"
		}),
		client: udpClient(func(s side, c *net.UDPConn, _ []byte) string {
			raw, err := c.SyscallConn()
			if err != nil {
				return errString(err)
			}
			stop, stopped := make(chan struct{}), make(chan error, 1)
			go func() {
				for {
					select {
					case <-stop:
						stopped <- nil
						return
					default:
					}
					if err := control(raw, func(fd int) error { return unix.Connect(fd, sockaddr(s.addr)) }); err != nil {
						stopped <- err
						return
					}
				}
			}()
			result := "all answers"
			for i := range uint32(5000) {
				sent, b := binary.BigEndian.AppendUint32(nil, i), make([]byte, 100)
				c.SetDeadline(time.Now().Add(time.Second))
				_, err := c.Write(sent)
				if err != nil {
					result = "write: " + errString(err)
					break
				}
				n, err := c.Read(b)
				if errors.Is(err, os.ErrDeadlineExceeded) {
					result = "an answer is lost"
					break
				}
				if err != nil || !bytes.Equal(b[:n], sent) {
					result = "wrong answer: " + errString(err)
					break
				}
			}
			close(stop)
			if err := <-stopped; err != nil {
				return "connect: " + errString(err)
			}
			c.SetDeadline(time.Now().Add(time.Second))
			if _, err := c.Write([]byte("end")); err != nil {
				return "write: " + errString(err)
			}
			return result
		}),
		wantServer: "ok",
		wantClient: "all answers",
	},
	{
		// A connected socket only gets datagrams of its peer.
		name: "udp/answer from another port",
		server: udpServer(func(s side, c *net.UDPConn, _ []byte, client netip.AddrPort) string {
			other, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(secondAddr(s.addr, 1)))
			if err != nil {
				return errString(err)
			}
			defer other.Close()
			_, err = other.WriteToUDPAddrPort([]byte("wrong"), client)
			time.Sleep(pause)
			_, err2 := c.WriteToUDPAddrPort([]byte("right"), client)
			return errString(errors.Join(err, err2))
		}),
		client: udpClient(func(_ side, _ *net.UDPConn, answer []byte) string {
			return string(answer)
		}),
		wantServer: "ok",
		wantClient: "right",
	}, {
		// A socket that is not connected gets datagrams of everybody. Protocols such as
		// TFTP answer from a new port. Inspired by TestGoKernelPacketMapping of sing-tun.
		name: "udp/answer from another port, not connected",
		server: udpServer(func(s side, _ *net.UDPConn, _ []byte, client netip.AddrPort) string {
			other, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(secondAddr(s.addr, 1)))
			if err != nil {
				return errString(err)
			}
			defer other.Close()
			_, err = other.WriteToUDPAddrPort([]byte("answer"), client)
			return errString(err)
		}),
		client: func(s side) (string, error) {
			c, err := net.ListenUDP(s.udpNetwork(), nil)
			if err != nil {
				return "", err
			}
			defer c.Close()
			if _, err := c.WriteToUDPAddrPort([]byte("hello"), s.addr); err != nil {
				return "write: " + errString(err), nil
			}
			c.SetReadDeadline(time.Now().Add(time.Second))
			b := make([]byte, 100)
			n, from, err := c.ReadFromUDPAddrPort(b)
			if err != nil {
				return errString(err), nil
			}
			if from.Port() != secondAddr(s.addr, 1).Port() {
				return "wrong port", nil
			}
			return string(b[:n]), nil
		},
		wantServer: "ok",
		wantClient: "answer",
	},
}

// rejectedPort is a port for which the peer answers with an ICMP error.
const rejectedPort = 9

// dropPackets drops all packets to addr in the network namespace of the agent if
// action is "-A", and stops that if it is "-D".
func dropPackets(action string, addr netip.AddrPort) error {
	name := "iptables"
	if addr.Addr().Is6() {
		name = "ip6tables"
	}
	var errs []error
	// The default can be the version for nftables, which does not work in gVisor.
	for _, cmd := range []string{name, name + "-legacy"} {
		out, err := exec.Command(cmd, action, "INPUT", "-p", "tcp", "--dport", fmt.Sprint(addr.Port()), "-j", "DROP").CombinedOutput()
		if err == nil {
			return nil
		}
		errs = append(errs, fmt.Errorf("%s: %v: %s", cmd, err, out))
	}
	return errors.Join(errs...)
}

// pause is long enough for a packet to arrive at the other side.
const pause = 300 * time.Millisecond

// udpSizes are the sizes of the datagrams that both sides send.
var udpSizes = []int{1, 0, 1400, 2}

// tcpServer returns a server that calls f for one connection and then closes it.
func tcpServer(f func(side, *net.TCPConn) string) func(side) (string, error) {
	return func(s side) (string, error) {
		l, err := listenTCP(s.addr)
		if err != nil {
			return "", err
		}
		defer l.Close()
		s.ready()
		l.SetDeadline(time.Now().Add(caseTimeout))
		c, err := l.AcceptTCP()
		if err != nil {
			return "", err
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(caseTimeout))
		return f(s, c), nil
	}
}

// tcpClient returns a client that calls f for one connection and then closes it.
func tcpClient(f func(side, *net.TCPConn) string) func(side) (string, error) {
	return func(s side) (string, error) {
		c, err := dialTCP(s)
		if err != nil {
			return "", err
		}
		defer c.Close()
		return f(s, c), nil
	}
}

func listenTCP(addr netip.AddrPort) (*net.TCPListener, error) {
	// Go uses MPTCP for listeners by default. gVisor does not have it.
	var lc net.ListenConfig
	lc.SetMultipathTCP(false)
	l, err := lc.Listen(context.Background(), "tcp", addr.String())
	if err != nil {
		return nil, err
	}
	return l.(*net.TCPListener), nil
}

func dialTCP(s side) (*net.TCPConn, error) {
	deadline := time.Now().Add(caseTimeout)
	c, err := net.DialTimeout("tcp", s.addr.String(), caseTimeout)
	if err != nil {
		return nil, err
	}
	c.SetDeadline(deadline)
	return c.(*net.TCPConn), nil
}

// control calls f with the file descriptor of c.
func control(c syscall.RawConn, f func(fd int) error) error {
	var ferr error
	if err := c.Control(func(fd uintptr) { ferr = f(int(fd)) }); err != nil {
		return err
	}
	return ferr
}

// sockaddr returns the argument of the connect system call for a.
func sockaddr(a netip.AddrPort) unix.Sockaddr {
	if a.Addr().Is4() {
		return &unix.SockaddrInet4{Port: int(a.Port()), Addr: a.Addr().As4()}
	}
	return &unix.SockaddrInet6{Port: int(a.Port()), Addr: a.Addr().As16()}
}

// resetConns is the number of connections in the case with resets right after
// accept. The result of a single one depends on timing.
const resetConns = 200

const manyConns = 100

func manyServer(s side) (string, error) {
	l, err := listenTCP(s.addr)
	if err != nil {
		return "", err
	}
	defer l.Close()
	s.ready()
	l.SetDeadline(time.Now().Add(caseTimeout))
	var wg sync.WaitGroup
	defer wg.Wait()
	for i := range manyConns {
		c, err := l.AcceptTCP()
		if err != nil {
			return fmt.Sprintf("%d connections, then %s", i, errString(err)), nil
		}
		c.SetDeadline(time.Now().Add(caseTimeout))
		wg.Go(func() {
			defer c.Close()
			io.Copy(c, c)
		})
	}
	return fmt.Sprintf("%d connections", manyConns), nil
}

func manyClient(s side) (string, error) {
	results := make([]error, manyConns)
	var wg sync.WaitGroup
	for i := range results {
		wg.Go(func() {
			c, err := dialTCP(s)
			if err != nil {
				results[i] = err
				return
			}
			defer c.Close()
			sent := bytes.Repeat([]byte{byte(i)}, 10000)
			_, werr := c.Write(sent)
			got, rerr := []byte(nil), c.CloseWrite()
			if rerr == nil {
				got, rerr = io.ReadAll(c)
			}
			results[i] = errors.Join(werr, rerr)
			if results[i] == nil && !bytes.Equal(got, sent) {
				results[i] = errors.New("wrong data")
			}
		})
	}
	wg.Wait()
	failed := slices.DeleteFunc(results, func(err error) bool { return err == nil })
	result := fmt.Sprintf("%d of %d connections ok", manyConns-len(failed), manyConns)
	if len(failed) > 0 {
		result += ", first error: " + errString(failed[0])
	}
	return result, nil
}

// udpServer returns a server that calls f with the first datagram and its sender.
func udpServer(f func(s side, c *net.UDPConn, first []byte, client netip.AddrPort) string) func(side) (string, error) {
	return func(s side) (string, error) {
		c, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(s.addr))
		if err != nil {
			return "", err
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(caseTimeout))
		s.ready()
		b := make([]byte, 2000)
		n, client, err := c.ReadFromUDPAddrPort(b)
		if err != nil {
			return "", err
		}
		return f(s, c, b[:n], netip.AddrPortFrom(client.Addr().Unmap(), client.Port())), nil
	}
}

// udpClient returns a client that calls f with the first answer of the server.
func udpClient(f func(s side, c *net.UDPConn, answer []byte) string) func(side) (string, error) {
	return func(s side) (string, error) {
		c, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(s.addr))
		if err != nil {
			return "", err
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(caseTimeout))
		answer, err := ask(c, false)
		if err != nil {
			return "", err
		}
		return f(s, c, answer), nil
	}
}

// ask sends a datagram and returns the answer. If retry is true, it sends the
// datagram again if it is refused.
func ask(c *net.UDPConn, retry bool) ([]byte, error) {
	b := make([]byte, 2000)
	for {
		_, err := c.Write([]byte("hello"))
		if err == nil {
			var n int
			if n, err = c.Read(b); err == nil {
				return b[:n], nil
			}
		}
		if !retry || !errors.Is(err, unix.ECONNREFUSED) {
			return nil, err
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// testData returns the first n bytes of the data that all cases send. It does not
// repeat, so that lost and swapped blocks are found.
func testData(n int) []byte {
	b := make([]byte, n)
	rand.NewChaCha8([32]byte{}).Read(b)
	return b
}

// checkData returns an error if b is not the start of the test data.
func checkData(b []byte) error {
	want := testData(len(b))
	if bytes.Equal(b, want) {
		return nil
	}
	for i := range b {
		if b[i] != want[i] {
			return fmt.Errorf("wrong data at %d", i)
		}
	}
	return nil
}

func writeData(w io.Writer, n int) error {
	_, err := w.Write(testData(n))
	return err
}

// exitData is more than what fits in the buffers on the way.
const exitData = 1 << 20

// allOrMissing is readAll for data of which any part can be missing.
func allOrMissing(c *net.TCPConn) string {
	got := readAll(c)
	if got == fmt.Sprintf("all %d bytes, then EOF", exitData) {
		return "all data"
	}
	for _, end := range []string{"EOF", "connection reset by peer", "timeout"} {
		if strings.HasSuffix(got, " bytes, then "+end) {
			return "data is missing"
		}
	}
	return got
}

// readAll reads what writeData wrote until the connection ends.
func readAll(c *net.TCPConn) string {
	b, err := io.ReadAll(c)
	if err := checkData(b); err != nil {
		return err.Error()
	}
	if err != nil {
		return fmt.Sprintf("%d bytes, then %s", len(b), errString(err))
	}
	return fmt.Sprintf("all %d bytes, then EOF", len(b))
}

// reset closes c with a reset.
func reset(c *net.TCPConn) {
	if err := errors.Join(c.SetLinger(0), c.Close()); err != nil {
		panic(fmt.Sprintf("resetting a connection: %v", err))
	}
}

// waitFor waits in a single system call until one of events occurs, and returns false
// if it did not return in time. Applications that do not use Go wait like this.
func waitFor(c syscall.Conn, events int16, timeout time.Duration) bool {
	raw, err := c.SyscallConn()
	if err != nil {
		panic(err)
	}
	for deadline := time.Now().Add(timeout); ; {
		fds := []unix.PollFd{{Events: events}}
		var n int
		err := control(raw, func(fd int) (err error) {
			fds[0].Fd = int32(fd)
			n, err = unix.Poll(fds, max(0, int(time.Until(deadline).Milliseconds())))
			return err
		})
		if err == nil {
			return n > 0
		}
		// The Go runtime interrupts system calls with signals.
		if !errors.Is(err, unix.EINTR) {
			panic(err)
		}
	}
}

func readN(c *net.TCPConn, n int) string {
	if _, err := io.ReadFull(c, make([]byte, n)); err != nil {
		return "read: " + errString(err)
	}
	return fmt.Sprintf("%d bytes", n)
}

// exchange writes and reads n bytes at the same time.
func exchange(c *net.TCPConn, n int) string {
	written := make(chan error, 1)
	go func() { written <- errors.Join(writeData(c, n), c.CloseWrite()) }()
	got := readAll(c)
	if err := <-written; err != nil {
		return got + ", write: " + errString(err)
	}
	return got
}

// pollString returns the events of c.
func pollString(c *net.TCPConn) string {
	names := []struct {
		event int16
		name  string
	}{
		{unix.POLLIN, "IN"}, {unix.POLLOUT, "OUT"}, {unix.POLLRDHUP, "RDHUP"}, {unix.POLLERR, "ERR"}, {unix.POLLHUP, "HUP"},
	}
	raw, err := c.SyscallConn()
	if err != nil {
		return errString(err)
	}
	var got []string
	if err := raw.Control(func(fd uintptr) {
		fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN | unix.POLLOUT | unix.POLLRDHUP}}
		if _, err := unix.Poll(fds, 0); err != nil {
			got = append(got, errString(err))
		}
		for _, n := range names {
			if fds[0].Revents&n.event != 0 {
				got = append(got, n.name)
			}
		}
	}); err != nil {
		return errString(err)
	}
	return strings.Join(got, " ")
}

// writeUntilError writes until the peer has reset the connection.
func writeUntilError(c *net.TCPConn) string {
	for {
		if _, err := c.Write([]byte("x")); err != nil {
			return errString(err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// secondAddr returns the address of server i in a case with two servers.
func secondAddr(addr netip.AddrPort, i int) netip.AddrPort {
	return netip.AddrPortFrom(addr.Addr(), addr.Port()+uint16(i)*10000)
}

func portString(a, b netip.AddrPort) string {
	if a.Port() == b.Port() {
		return "same client port"
	}
	return "different client ports"
}

func addrString(got, want netip.Addr) string {
	if got.Unmap() == want {
		return "the address of the peer"
	}
	return "another address"
}

// errString returns a string that does not depend on ports or on timing.
func errString(err error) string {
	var errno unix.Errno
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, os.ErrDeadlineExceeded), errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.As(err, &errno):
		return errno.Error()
	}
	return err.Error()
}

// TestCheckData checks that the cases find wrong data.
func TestCheckData(t *testing.T) {
	const block = 32 << 10
	for name, change := range map[string]func(b []byte) []byte{
		"changed byte": func(b []byte) []byte { b[len(b)-1]++; return b },
		"swapped blocks": func(b []byte) []byte {
			first := bytes.Clone(b[:block])
			copy(b, b[len(b)-block:])
			copy(b[len(b)-block:], first)
			return b
		},
		"lost block": func(b []byte) []byte { return append(b[:block], b[2*block:]...) },
	} {
		if err := checkData(change(testData(16 << 20))); err == nil {
			t.Errorf("%s: not found", name)
		}
	}
	if err := checkData(testData(16 << 20)); err != nil {
		t.Errorf("correct data: %v", err)
	}
}
