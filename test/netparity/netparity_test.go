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

// Package netparity_test checks that applications see the same network behavior
// with netgofer as on Linux. Syscall tests check netstack itself. It is an
// environment here to show whether a problem is in netgofer.
//
// Each case is a small client and server. One side runs in the environment under
// test, and the other one on Linux in another network namespace. Cases run in both
// directions if the environment and the case allow that, with IPv4 and IPv6. The
// environments are:
//
//   - host: Linux, in the network namespace of the test
//   - netns: Linux, in a network namespace
//   - netstack: gVisor with --network=sandbox
//   - netgofer: the same with --netgofer=proxy
//
// The expected results are those of Linux, so the first two environments check the
// test itself. Cases that gVisor does not pass yet are in knownFailures. They are
// reported as skipped, with the reason. The end of the log lists the environments in
// which each case failed: if netstack passes a case, the problem is in netgofer.
//
// The counters of the network stacks show that the packets that a case is about, such
// as a reset, were really sent.
//
// The test needs root and the commands ip and iptables:
//
//	make netparity-tests
package netparity_test

import (
	"cmp"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"testing"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/test/testutil"
	"gvisor.dev/gvisor/runsc/specutils"
)

// environment is where the application under test runs.
type environment struct {
	name string
	// netns is false if the application uses the network namespace of the test.
	netns bool
	// runscFlags is nil if the application runs on Linux.
	runscFlags []string
	// slowListen is true if clients can reach a server only a moment after it
	// listens, when netgofer has a socket for it on the host.
	slowListen bool
	// noUDPServer is true if clients cannot reach a UDP server in this environment.
	noUDPServer bool
}

// The command iptables needs --net-raw.
var environments = []environment{
	{name: "host"},
	{name: "netns", netns: true},
	{name: "netstack", netns: true, runscFlags: []string{"--network=sandbox", "--net-raw"}},
	{name: "netgofer", netns: true, runscFlags: []string{"--network=sandbox", "--net-raw", "--netgofer=proxy", "--netgofer-inbound=listeners"}, slowListen: true, noUDPServer: true},
}

// knownFailure is a case that is allowed to fail until gVisor behaves like Linux.
type knownFailure struct {
	env string
	// role is what the application under test does: "server" or "client".
	role string
	name string
	// network is "ipv4" or "ipv6", or empty for both.
	network string
	// server and client are the wrong results. An empty string means that the result is
	// the same as on Linux. Any other result is a new problem.
	server, client string
	// random is true if the case only fails sometimes. Other cases must be removed from
	// the list when they pass.
	random bool
	// stalls is true if a transfer can also end early because of a timeout.
	stalls bool
	reason string
}

const (
	noResets    = "netgofer ends the connection normally after a reset"
	otherPort   = "by design: netgofer opens a connection of its own, which has another port"
	noICMPError = "netgofer does not forward ICMP errors"
	stalls      = "large transfers through netgofer can stall for several seconds"
	refused     = "netgofer refuses a connection if the server resets it right after accept"
	stillDials  = "netgofer still connects if the application gave up"
	onlyPeer    = "netgofer only forwards datagrams of the address to which the application sent one"
	usedUp      = "netgofer keeps closed UDP sockets for 30 seconds, and refuses everything when it has 4096 connections"
	otherError  = "netgofer refuses a connection if its own connection fails for any reason"
	hostAccepts = "by design: netgofer accepts a connection before a firewall rule in the sandbox can drop it"
	lateReset   = "netgofer sees a reset only after a while if the application and the client send nothing"
	noTimeout   = "TCP_USER_TIMEOUT only has an effect on the connection to netgofer"
	noICMPv6    = "netstack ignores the ICMPv6 error for an unreachable address"
	samePeer    = "netstack cannot connect two UDP sockets to the same peer"
	lostAtExit  = "the sandbox ends with the application, and data that is not sent yet is lost"
	noWakeup    = "netstack does not wake up an application that only waits for POLLRDHUP"
	connectLoss = "netstack loses datagrams while a UDP socket connects again"
)

// knownFailures are the cases that gVisor does not pass yet. All of them pass on
// Linux, both directly on the host and in a network namespace like that of a
// container: the test runs them there too, and does not allow a failure.
//
// If a case fails with both netstack and netgofer, the problem is in netstack.
//
// TODO(gvisor.dev/issue/13337): Fix the ones that are only in netgofer.
var knownFailures = []knownFailure{
	{env: "netstack", role: "client", name: "udp/two sockets with the same peer", client: "socket 2: address already in use", reason: samePeer},
	{env: "netgofer", role: "client", name: "udp/two sockets with the same peer", client: "socket 2: address already in use", reason: samePeer},
	{env: "netstack", role: "client", name: "udp/receive while connecting again", client: "an answer is lost", random: true, reason: connectLoss},
	{env: "netgofer", role: "client", name: "udp/receive while connecting again", server: "read: timeout", client: "an answer is lost", random: true, reason: connectLoss},
	{env: "netstack", role: "client", name: "tcp/wait for the end", client: "poll did not return, now it has IN OUT RDHUP", reason: noWakeup},
	{env: "netgofer", role: "client", name: "tcp/wait for the end", client: "poll did not return, now it has IN OUT RDHUP", reason: noWakeup},
	{env: "netstack", role: "client", name: "tcp/client exits after sending", server: "data is missing", random: true, reason: lostAtExit},
	{env: "netstack", role: "server", name: "tcp/server exits after sending", client: "data is missing", random: true, reason: lostAtExit},
	{env: "netgofer", role: "server", name: "tcp/server exits after sending", client: "data is missing", random: true, reason: lostAtExit},
	{env: "netgofer", role: "server", name: "tcp/server drops connections", client: "connected, then connection reset by peer", reason: hostAccepts},
	{env: "netgofer", role: "server", name: "tcp/client resets after half close", server: "all 0 bytes, then EOF, then poll did not return, now it has IN OUT RDHUP", reason: lateReset},
	{env: "netgofer", role: "client", name: "tcp/client exits after sending", server: "data is missing", random: true, reason: lostAtExit},
	{env: "netgofer", role: "client", name: "tcp/server resets right after accept", client: "connect: connection refused", random: true, reason: refused},
	{env: "netstack", role: "client", name: "tcp/host unreachable", network: "ipv6", client: "timeout", reason: noICMPv6},
	{env: "netgofer", role: "client", name: "tcp/host unreachable", client: "connection refused", reason: otherError},
	{env: "netgofer", role: "client", name: "tcp/no such host", client: "connection refused", reason: otherError},
	{env: "netgofer", role: "client", name: "tcp/server vanishes", client: "0 bytes, then timeout", reason: noTimeout},
	{env: "netgofer", role: "client", name: "tcp/client resets after half close", server: "all 0 bytes, then EOF, then poll did not return, now it has IN OUT RDHUP", reason: noResets},
	{env: "netgofer", role: "client", name: "tcp/server resets", client: "IN OUT RDHUP, then all 0 bytes, then EOF", reason: noResets},
	{env: "netgofer", role: "client", name: "tcp/client resets", server: "all 0 bytes, then EOF", reason: noResets},
	{env: "netgofer", role: "client", name: "tcp/listener closes", client: "all 0 bytes, then EOF", reason: noResets},
	{env: "netgofer", role: "client", name: "tcp/server closes with unread data", client: "all 0 bytes, then EOF", reason: noResets},
	{env: "netgofer", role: "client", name: "tcp/server resets after data", client: "all 1000 bytes, then EOF", reason: noResets},
	{env: "netgofer", role: "client", name: "tcp/server resets after the client half closed", client: "all 0 bytes, then EOF", reason: noResets},
	{env: "netgofer", role: "client", name: "tcp/client resets before accept", server: "all 0 bytes, then EOF", reason: noResets},
	{env: "netgofer", role: "client", name: "tcp/addresses", client: "the address of the peer, the server sees another port", reason: otherPort},
	{env: "netgofer", role: "client", name: "udp/addresses", client: "the server sees another port", reason: otherPort},
	{env: "netgofer", role: "client", name: "udp/two servers", server: "different client ports", reason: otherPort},
	{env: "netgofer", role: "client", name: "udp/no listener", client: "timeout, timeout", reason: noICMPError},
	{env: "netgofer", role: "client", name: "tcp/client gives up while connecting", server: "a connection that nobody wants", reason: stillDials},
	{env: "netgofer", role: "client", name: "udp/answer from another port, not connected", client: "timeout", reason: onlyPeer},
	{env: "netgofer", role: "client", name: "udp/many exchanges, then tcp", server: "accept: timeout", client: "UDP: connection refused, then TCP: connection refused", reason: usedUp},
	{env: "netgofer", role: "client", name: "tcp/both directions at once", random: true, stalls: true, reason: stalls},
	{env: "netgofer", role: "client", name: "tcp/slow reader", random: true, stalls: true, reason: stalls},
}

// stalled matches the result of one side if a transfer stopped until the timeout of
// either side. It does not match wrong data or a connection that failed.
var stalled = regexp.MustCompile(`^(timeout|(all )?\d+ bytes, then (timeout|EOF|connection reset by peer)(, write: (timeout|broken pipe|connection reset by peer))?)$`)

// explains returns true if k is the reason for the results of c.
func (k *knownFailure) explains(c testCase, server, client string) bool {
	if k == nil {
		return false
	}
	if k.stalls && strings.Contains(server+client, "timeout") {
		return (server == c.wantServer || stalled.MatchString(server)) && (client == c.wantClient || stalled.MatchString(client))
	}
	return server == cmp.Or(k.server, c.wantServer) && client == cmp.Or(k.client, c.wantClient)
}

// TestKnownFailures checks that the list does not hide other problems.
func TestKnownFailures(t *testing.T) {
	c := testCase{wantServer: "all 9 bytes, then EOF", wantClient: "ok"}
	lost := &knownFailure{server: "data is missing", random: true}
	stall := &knownFailure{random: true, stalls: true}
	for _, tc := range []struct {
		known          *knownFailure
		server, client string
		want           bool
	}{
		{nil, "data is missing", "ok", false},
		{lost, "data is missing", "ok", true},
		{lost, "data is missing", "timeout", false},
		{lost, "wrong data at 3", "ok", false},
		{stall, "5 bytes, then timeout", "ok", true},
		{stall, "all 5 bytes, then EOF", "timeout", true},
		{stall, "all 5 bytes, then EOF", "ok", false},
		{stall, "wrong data at 3", "timeout", false},
		{stall, "error: accept tcp: i/o timeout", "error: connection refused", false},
	} {
		if got := tc.known.explains(c, tc.server, tc.client); got != tc.want {
			t.Errorf("%+v explains server %q, client %q = %t, want %t", tc.known, tc.server, tc.client, got, tc.want)
		}
	}
}

func findKnownFailure(env, role, name, network string) *knownFailure {
	for i, k := range knownFailures {
		if k.env == env && k.role == role && k.name == name && (k.network == "" || k.network == network) {
			return &knownFailures[i]
		}
	}
	return nil
}

var addrs = []struct {
	name      string
	app, peer netip.Prefix
}{
	{"ipv4", netip.MustParsePrefix("192.0.2.1/24"), netip.MustParsePrefix("192.0.2.2/24")},
	{"ipv6", netip.MustParsePrefix("2001:db8::1/64"), netip.MustParsePrefix("2001:db8::2/64")},
}

func TestNetParity(t *testing.T) {
	for _, k := range knownFailures {
		if !slices.ContainsFunc(testCases, func(c testCase) bool { return c.name == k.name }) {
			t.Errorf("knownFailures has the unknown case %q", k.name)
		}
		if !slices.ContainsFunc(environments, func(e environment) bool { return e.name == k.env && e.runscFlags != nil }) {
			t.Errorf("knownFailures has %q for %q, which is not a gVisor environment", k.name, k.env)
		}
	}

	// The behavior of Linux depends on its version.
	var uname unix.Utsname
	if err := unix.Uname(&uname); err != nil {
		t.Fatalf("uname: %v", err)
	}
	t.Logf("Linux %s", unix.ByteSliceToString(uname.Release[:]))

	if os.Geteuid() != 0 {
		t.Skip("this test needs root")
	}
	res := results{failed: make(map[string][]string), linux: make(map[string]string)}
	for _, env := range environments {
		t.Run(env.name, func(t *testing.T) { testEnvironment(t, env, false, res) })
		t.Run(env.name+" exits", func(t *testing.T) { testEnvironment(t, env, true, res) })
	}
	for _, name := range slices.Sorted(maps.Keys(res.failed)) {
		t.Logf("differs from Linux: %s: %s", name, strings.Join(res.failed[name], ", "))
	}
}

// agents are the agents of an environment.
type agents struct {
	app, peer *agent
	// host is an agent on Linux in the network namespace of the sandbox. It only reads
	// the counters, which include the packets of netgofer. It is nil without a sandbox.
	host *agent
}

// startAgents starts an agent in env and one on Linux, with a network between them.
func startAgents(t *testing.T, env environment) agents {
	t.Helper()
	appNS, peerNS := setupNetwork(t, env.netns)
	a := agents{peer: startAgent(t, agentCmd(t, peerNS))}
	if env.runscFlags == nil {
		a.app = startAgent(t, agentCmd(t, appNS))
	} else {
		a.app = startAgent(t, runscCmd(t, appNS, env.runscFlags))
		a.host = startAgent(t, agentCmd(t, appNS))
	}
	return a
}

// counters returns the counters of a, or zeros if a is nil.
func (a *agent) counters(t *testing.T) counters {
	t.Helper()
	if a == nil {
		return counters{}
	}
	a.send(t, request{Counters: true})
	return a.receive(t).Counters
}

// results are collected from all environments.
type results struct {
	// failed has the environments in which each case failed.
	failed map[string][]string
	// linux has what was sent in each case on Linux, by the name of the subtest.
	linux map[string]string
}

// testEnvironment runs the cases with the given value of testCase.exits. If it is
// true, each of them has its own sandbox.
func testEnvironment(t *testing.T, env environment, exits bool, res results) {
	var all agents
	if !exits {
		all = startAgents(t, env)
	}
	// A new port for each run, so that a run does not see packets of another one.
	port := uint16(20000)
	for _, c := range testCases {
		if c.exits != exits {
			continue
		}
		for _, ip := range addrs {
			for _, role := range []string{"server", "client"} {
				if role == "server" && (c.onlyClient || env.noUDPServer && strings.HasPrefix(c.name, "udp/")) || role == "client" && c.onlyServer {
					continue
				}
				port++
				t.Run(fmt.Sprintf("%s/%s/app is %s", c.name, ip.name, role), func(t *testing.T) {
					a := all
					if exits {
						a = startAgents(t, env)
					}
					server, client := a.app, a.peer
					serverAddr, clientAddr := ip.app.Addr(), ip.peer.Addr()
					if role == "client" {
						server, client = client, server
						serverAddr, clientAddr = clientAddr, serverAddr
					}
					name := fmt.Sprintf("%s, app is %s", c.name, role)
					matches := false
					defer func() {
						if !matches && !slices.Contains(res.failed[name], env.name) {
							res.failed[name] = append(res.failed[name], env.name)
						}
					}()
					addr := netip.AddrPortFrom(serverAddr, port)
					appBefore, hostBefore, peerBefore := a.app.counters(t), a.host.counters(t), a.peer.counters(t)
					if c.server != nil {
						server.send(t, request{Case: c.name, Server: true, Addr: addr, Peer: clientAddr, Exit: c.exits && role == "server"})
						if r := server.receive(t); !r.Ready {
							t.Fatalf("server: %s", r.Result)
						}
						if role == "server" && env.slowListen {
							network, _, _ := strings.Cut(c.name, "/")
							ports := []uint16{addr.Port()}
							if c.twoServers {
								ports = append(ports, secondAddr(addr, 1).Port())
							}
							a.host.send(t, request{Network: network, WaitPorts: ports})
							if r := a.host.receive(t); !r.Ready {
								t.Fatalf("netgofer: %s", r.Result)
							}
						}
					}
					client.send(t, request{Case: c.name, Addr: addr, Peer: serverAddr, Exit: c.exits && role == "client"})
					gotClient, gotServer := client.receive(t).Result, ""
					if c.server != nil {
						gotServer = server.receive(t).Result
					}

					// The application cannot be asked after it exited.
					var appSent counters
					if !exits {
						appSent = a.app.counters(t).minus(appBefore)
					}
					hostSent, peerSent := a.host.counters(t).minus(hostBefore), a.peer.counters(t).minus(peerBefore)
					wantApp, wantPeer := c.serverSends, c.clientSends
					if role == "client" {
						wantApp, wantPeer = wantPeer, wantApp
					}
					// With netgofer, the host kernel refuses clients if the application has
					// no server.
					sandboxSent := appSent
					sandboxSent.Resets += hostSent.Resets
					sandboxSent.ICMPErrors += hostSent.ICMPErrors
					for _, side := range []struct {
						name  string
						want  packets
						sent  counters
						known bool
					}{{"application", wantApp, sandboxSent, !exits}, {"peer", wantPeer, peerSent, true}} {
						if side.known && side.want.Resets && side.sent.Resets == 0 {
							t.Errorf("the case is not valid: the %s sent no reset", side.name)
						}
						if side.known && side.want.ICMPErrors && side.sent.ICMPErrors == 0 {
							t.Errorf("the case is not valid: the %s sent no ICMP error", side.name)
						}
					}
					sent := fmt.Sprintf("application: %v; peer: %v", appSent, peerSent)
					if exits {
						sent = fmt.Sprintf("application: unknown, it exited; peer: %v", peerSent)
					}
					subtest := fmt.Sprintf("%s/%s/%s", c.name, ip.name, role)
					if env.runscFlags == nil {
						res.linux[subtest] = sent
					}

					known := findKnownFailure(env.name, role, c.name, ip.name)
					if gotServer == c.wantServer && gotClient == c.wantClient {
						matches = true
						if known != nil && !known.random {
							t.Errorf("this passes now, remove it from knownFailures")
						}
						return
					}
					diff := fmt.Sprintf("server: got %q, want %q; client: got %q, want %q", gotServer, c.wantServer, gotClient, c.wantClient)
					// This helps to find the reason, for example if packets got lost.
					diff += "\nsent: " + sent
					if a.host != nil {
						diff += fmt.Sprintf("; host: %v", hostSent)
					}
					if l, ok := res.linux[subtest]; ok {
						diff += "\nsent on Linux: " + l
					}
					if known.explains(c, gotServer, gotClient) {
						t.Skipf("known failure: %s: %s", known.reason, diff)
					}
					t.Error(diff)
				})
			}
		}
	}
}

// networks is the number of calls of setupNetwork.
var networks int

// setupNetwork connects two network namespaces with a veth pair and returns their
// names. If netns is false, the first one is the namespace of the test, and its
// name is empty.
func setupNetwork(t *testing.T, netns bool) (app, peer string) {
	t.Helper()
	networks++
	id := fmt.Sprintf("np%d-%d", os.Getpid(), networks)
	peer = id + "-peer"
	ip(t, "", "netns add %s", peer)
	t.Cleanup(func() { ip(t, "", "netns del %s", peer) })
	if netns {
		app = id + "-app"
		ip(t, "", "netns add %s", app)
		t.Cleanup(func() { ip(t, "", "netns del %s", app) })
	}
	ip(t, app, "link add %s type veth peer name eth0 netns %s", id, peer)
	if !netns {
		// Do not wait until the kernel deletes the namespace of the peer.
		t.Cleanup(func() { ip(t, "", "link del %s", id) })
	}
	for _, a := range addrs {
		ip(t, app, "addr add %s dev %s nodad", a.app, id)
		ip(t, peer, "addr add %s dev eth0 nodad", a.peer)
	}
	ip(t, app, "link set %s up", id)
	ip(t, peer, "link set eth0 up")
	if netns {
		ip(t, app, "link set lo up")
	}
	for cmd, reject := range map[string]string{"iptables": "icmp-host-unreachable", "ip6tables": "icmp6-addr-unreachable"} {
		args := strings.Fields(fmt.Sprintf("netns exec %s %s -A INPUT -p tcp --dport %d -j REJECT --reject-with %s", peer, cmd, rejectedPort, reject))
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %s: %v\n%s", strings.Join(args, " "), err, out)
		}
	}
	return app, peer
}

// ip runs the ip command in the network namespace netns.
func ip(t *testing.T, netns, format string, args ...any) {
	t.Helper()
	a := strings.Fields(fmt.Sprintf(format, args...))
	if netns != "" {
		a = append([]string{"-n", netns}, a...)
	}
	if out, err := exec.Command("ip", a...).CombinedOutput(); err != nil {
		t.Fatalf("ip %s: %v\n%s", strings.Join(a, " "), err, out)
	}
}

// agentCmd returns a command that runs an agent on Linux.
func agentCmd(t *testing.T, netns string) *exec.Cmd {
	t.Helper()
	cmd := exec.Command(executable(t))
	if netns != "" {
		cmd = exec.Command("ip", "netns", "exec", netns, executable(t))
	}
	cmd.Env = append(os.Environ(), agentEnv+"=1")
	return cmd
}

// runscCmd returns a command that runs an agent in a sandbox.
func runscCmd(t *testing.T, netns string, flags []string) *exec.Cmd {
	t.Helper()
	if err := testutil.ConfigureExePath(); err != nil {
		t.Fatalf("ConfigureExePath(): %v", err)
	}
	spec := testutil.NewSpecWithArgs(executable(t))
	spec.Process.Env = append(spec.Process.Env, agentEnv+"=1")
	// The agent needs no files. runsc leaves a mount in its root directory, which is in
	// the temporary directory, and then the next sandbox cannot mount that.
	spec.Mounts = nil
	spec.Linux = &specs.Linux{Namespaces: []specs.LinuxNamespace{
		{Type: specs.PIDNamespace},
		{Type: specs.MountNamespace},
		{Type: specs.NetworkNamespace, Path: "/var/run/netns/" + netns},
	}}
	bundleDir, cleanup, err := testutil.SetupBundleDir(spec)
	if err != nil {
		t.Fatalf("SetupBundleDir(): %v", err)
	}
	t.Cleanup(cleanup)
	rootDir, cleanup, err := testutil.SetupRootDir()
	if err != nil {
		t.Fatalf("SetupRootDir(): %v", err)
	}
	t.Cleanup(cleanup)
	args := append([]string{"--root=" + rootDir, "--ignore-cgroups"}, flags...)
	return exec.Command(specutils.ExePath, append(args, "run", "--bundle="+bundleDir, testutil.RandomContainerID())...)
}

func executable(t *testing.T) string {
	t.Helper()
	path, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable(): %v", err)
	}
	return path
}
