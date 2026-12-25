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

package sandbox

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"gvisor.dev/gvisor/pkg/cleanup"
	"gvisor.dev/gvisor/runsc/boot/sentryapi"
	"gvisor.dev/gvisor/runsc/config"
)

const (
	l3TestDevice  = "mesh0"
	l3TestPodIP   = "10.0.0.1"
	l3TestPeerIP  = "10.0.0.254"
	l3TestPodPort = 7000
)

func l3TestConfig() *config.Config {
	return &config.Config{
		Network:            config.NetworkSandbox,
		XDP:                config.XDP{Mode: config.XDPModeOff},
		NumNetworkChannels: 1,
		L3ForwardingDevice: l3TestDevice,
	}
}

// setupL3Uplink creates a pod-like namespace whose uplink's peer, in a second
// namespace, has the gateway address. It returns the peer's namespace and the
// link that collectLinksAndRoutes finds.
func setupL3Uplink(t *testing.T, conf *config.Config) (*os.File, *sentryapi.FDBasedLink) {
	t.Helper()
	setupVethInterface(t, "testveth0", netip.MustParsePrefix(l3TestPodIP+"/24"))
	setupLoopback(t)

	var peerNS *os.File
	if err := inNetNS(nil, func() (err error) {
		peerNS, err = openCurrentNetNS()
		return err
	}); err != nil {
		t.Fatalf("Failed to create peer netns: %v", err)
	}
	t.Cleanup(func() { peerNS.Close() })
	peer, err := netlink.LinkByName("testveth0-peer")
	if err != nil {
		t.Fatalf("Failed to get peer link: %v", err)
	}
	if err := netlink.LinkSetNsFd(peer, int(peerNS.Fd())); err != nil {
		t.Fatalf("Failed to move peer link: %v", err)
	}
	if err := inNetNS(peerNS, func() error {
		peer, err := netlink.LinkByName("testveth0-peer")
		if err != nil {
			return err
		}
		if err := netlink.AddrAdd(peer, &netlink.Addr{IPNet: prefixIPNet(netip.MustParsePrefix(l3TestPeerIP + "/24"))}); err != nil {
			return err
		}
		return netlink.LinkSetUp(peer)
	}); err != nil {
		t.Fatalf("Failed to configure peer link: %v", err)
	}
	addRoute(t, netip.Prefix{}, netip.MustParseAddr(l3TestPeerIP))

	args, err := collectLinksAndRoutes(conf, false, false)
	if err != nil {
		t.Fatalf("collectLinksAndRoutes failed: %v", err)
	}
	if len(args.FDBasedLinks) != 1 {
		t.Fatalf("got links %+v, want 1", args.FDBasedLinks)
	}
	link := &args.FDBasedLinks[0]
	// Veth interfaces get an IPv6 link-local address some time after they come
	// up. It is accepted, but not relevant here.
	link.NumChannels = 1
	return peerNS, link
}

func mustSetupL3Forwarding(t *testing.T, link *sentryapi.FDBasedLink, conf *config.Config) *os.File {
	t.Helper()
	files, err := setupL3Forwarding(link, conf)
	if err != nil {
		t.Fatalf("setupL3Forwarding failed: %v", err)
	}
	if len(files) != 1 {
		t.Fatalf("got %d files, want 1", len(files))
	}
	t.Cleanup(func() { files[0].Close() })
	return files[0]
}

func ipChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return ^uint16(sum)
}

// udpFrame builds an Ethernet frame. The UDP checksum is optional for IPv4.
func udpFrame(dstMAC, srcMAC net.HardwareAddr, src, dst netip.AddrPort, payload []byte) []byte {
	eth := append(append(bytes.Clone(dstMAC), srcMAC...), 0x08, 0x00)
	ip := make([]byte, 20)
	ip[0], ip[8], ip[9] = 0x45, 64, unix.IPPROTO_UDP
	binary.BigEndian.PutUint16(ip[2:], uint16(28+len(payload)))
	copy(ip[12:], src.Addr().AsSlice())
	copy(ip[16:], dst.Addr().AsSlice())
	binary.BigEndian.PutUint16(ip[10:], ipChecksum(ip))
	udp := make([]byte, 8)
	binary.BigEndian.PutUint16(udp[0:], src.Port())
	binary.BigEndian.PutUint16(udp[2:], dst.Port())
	binary.BigEndian.PutUint16(udp[4:], uint16(8+len(payload)))
	return bytes.Join([][]byte{eth, ip, udp, payload}, nil)
}

// TestL3ForwardingTraffic plays the role of the sentry on the returned socket
// and checks that packets are routed in both directions.
func TestL3ForwardingTraffic(t *testing.T) {
	requireRoot(t)
	conf := l3TestConfig()
	peerNS, link := setupL3Uplink(t, conf)
	uplinkMAC := link.LinkAddress
	sock := mustSetupL3Forwarding(t, link, conf)

	if bytes.Equal(link.LinkAddress, uplinkMAC) {
		t.Errorf("link still has the uplink's MAC address %v", uplinkMAC)
	}
	if present, err := isAddressOnInterface("testveth0", netip.MustParsePrefix(l3TestPodIP+"/24")); err != nil || !present {
		t.Errorf("isAddressOnInterface(uplink) = (%v, %v), want (true, nil)", present, err)
	}
	outer, err := netlink.LinkByName(l3TestDevice)
	if err != nil {
		t.Fatalf("Failed to get outer device: %v", err)
	}
	// The sentry would answer ARP requests for its address.
	addNeighbor(t, outer, netip.MustParseAddr(l3TestPodIP), link.LinkAddress.String())

	var conn *net.UDPConn
	if err := inNetNS(peerNS, func() (err error) {
		conn, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(l3TestPeerIP)})
		return err
	}); err != nil {
		t.Fatalf("Failed to listen in peer netns: %v", err)
	}
	defer conn.Close()
	peerAddr := conn.LocalAddr().(*net.UDPAddr).AddrPort()
	peerAddr = netip.AddrPortFrom(peerAddr.Addr().Unmap(), peerAddr.Port())
	podAddr := netip.AddrPortFrom(netip.MustParseAddr(l3TestPodIP), l3TestPodPort)

	// Network to sandbox. This also needs proxy ARP on the uplink.
	in := []byte("to the sandbox")
	if _, err := conn.WriteToUDPAddrPort(in, podAddr); err != nil {
		t.Fatalf("Failed to send to the sandbox: %v", err)
	}
	fd := int(sock.Fd())
	received := 0
	buf := make([]byte, 2048)
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
		pfd := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		n, err := unix.Poll(pfd, 300)
		if err != nil && !errors.Is(err, unix.EINTR) {
			t.Fatalf("poll failed: %v", err)
		}
		if n <= 0 {
			if received > 0 {
				break // Quiet after the packet, so there is no duplicate.
			}
			continue
		}
		n, err = unix.Read(fd, buf)
		if err != nil {
			t.Fatalf("Failed to read from the sandbox socket: %v", err)
		}
		if bytes.HasSuffix(buf[:n], in) {
			received++
		}
	}
	if received != 1 {
		t.Errorf("sandbox received the packet %d times, want 1", received)
	}

	// Sandbox to network.
	out := []byte("from the sandbox")
	if _, err := unix.Write(fd, udpFrame(outer.Attrs().HardwareAddr, link.LinkAddress, podAddr, peerAddr, out)); err != nil {
		t.Fatalf("Failed to write to the sandbox socket: %v", err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline failed: %v", err)
	}
	n, from, err := conn.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatalf("Failed to receive from the sandbox: %v", err)
	}
	if got := buf[:n]; !bytes.Equal(got, out) || from.Addr().Unmap() != podAddr.Addr() {
		t.Errorf("received %q from %v, want %q from %v", got, from, out, podAddr)
	}
}

// l3Snapshot returns the uplink state that setupL3Forwarding changes.
func l3Snapshot(t *testing.T) string {
	t.Helper()
	uplink, err := netlink.LinkByName("testveth0")
	if err != nil {
		t.Fatalf("Failed to get uplink: %v", err)
	}
	var b strings.Builder
	for _, s := range []string{"conf/testveth0/forwarding", "conf/testveth0/proxy_arp", "neigh/testveth0/proxy_delay"} {
		v, err := os.ReadFile("/proc/sys/net/ipv4/" + s)
		if err != nil {
			t.Fatalf("Failed to read sysctl: %v", err)
		}
		fmt.Fprintf(&b, "%s=%s", s, v)
	}
	routes, err := netlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{Table: unix.RT_TABLE_LOCAL, LinkIndex: uplink.Attrs().Index}, netlink.RT_FILTER_TABLE|netlink.RT_FILTER_OIF)
	if err != nil {
		t.Fatalf("Failed to list routes: %v", err)
	}
	for _, r := range routes {
		fmt.Fprintf(&b, "%v\n", r)
	}
	return b.String()
}

// TestL3ForwardingLocalAccess checks what the sandbox can reach in the network
// namespace itself, with and without a netfilter rule.
func TestL3ForwardingLocalAccess(t *testing.T) {
	requireRoot(t)
	conf := l3TestConfig()
	_, link := setupL3Uplink(t, conf)
	sock := mustSetupL3Forwarding(t, link, conf)
	outer, err := netlink.LinkByName(l3TestDevice)
	if err != nil {
		t.Fatalf("Failed to get outer device: %v", err)
	}

	// The device must not take part in IPv6 at all.
	if addrs, err := netlink.AddrList(outer, netlink.FAMILY_V6); err != nil || len(addrs) != 0 {
		t.Errorf("AddrList(outer, IPv6) = (%v, %v), want none", addrs, err)
	}
	if v, err := os.ReadFile("/proc/sys/net/ipv6/conf/" + l3TestDevice + "/disable_ipv6"); err == nil && strings.TrimSpace(string(v)) != "1" {
		t.Errorf("disable_ipv6 = %q, want 1", v)
	}

	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("Failed to listen: %v", err)
	}
	defer conn.Close()
	port := conn.LocalAddr().(*net.UDPAddr).AddrPort().Port()
	pod := netip.AddrPortFrom(netip.MustParseAddr(l3TestPodIP), l3TestPodPort)
	loopback := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)
	remote := netip.AddrPortFrom(netip.MustParseAddr(l3TestPeerIP), 53)
	// received reports whether a frame from the sandbox reaches the listener.
	received := func(what string, frame []byte) bool {
		t.Helper()
		if _, err := unix.Write(int(sock.Fd()), frame); err != nil {
			t.Fatalf("Failed to write %s: %v", what, err)
		}
		if err := conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond)); err != nil {
			t.Fatalf("SetReadDeadline failed: %v", err)
		}
		n, _, err := conn.ReadFromUDPAddrPort(make([]byte, 100))
		if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("Failed to receive %s: %v", what, err)
		}
		return n > 0
	}
	frame := func(src, dst netip.AddrPort) []byte {
		return udpFrame(outer.Attrs().HardwareAddr, link.LinkAddress, src, dst, []byte("hello"))
	}
	direct := frame(pod, loopback)
	// The kernel handles a tag with VLAN ID 0 as if it was not there.
	tagged := append(append(bytes.Clone(direct[:12]), 0x81, 0x00, 0x00, 0x00), direct[12:]...)
	if received("packet to loopback", direct) {
		t.Error("the sandbox can reach a loopback listener")
	}
	if received("priority-tagged packet to loopback", tagged) {
		t.Error("the sandbox can reach a loopback listener with a VLAN tag")
	}

	// This is not a subtest, as those run on a thread in another namespace.
	args := []string{"-t", "nat", "-A", "PREROUTING", "-i", l3TestDevice, "-p", "udp", "--dport", "53", "-j", "DNAT", "--to-destination", loopback.String()}
	if out, err := exec.Command("iptables", args...).CombinedOutput(); err != nil {
		t.Logf("Not testing redirection because iptables failed: %v: %s", err, out)
	} else {
		if !received("packet matching the redirect rule", frame(pod, remote)) {
			t.Error("a netfilter rule cannot redirect sandbox traffic to loopback")
		}
		spoofed := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.9"), l3TestPodPort)
		if received("packet from loopback", frame(spoofed, remote)) {
			t.Error("the sandbox can send from a loopback address")
		}
	}

	// Check that the filter is what stopped these packets.
	if err := netlink.QdiscDel(&netlink.GenericQdisc{
		QdiscAttrs: netlink.QdiscAttrs{LinkIndex: outer.Attrs().Index, Handle: netlink.MakeHandle(0xffff, 0), Parent: netlink.HANDLE_CLSACT},
		QdiscType:  "clsact",
	}); err != nil {
		t.Fatalf("Failed to remove the filter: %v", err)
	}
	if !received("packet to loopback without filter", direct) || !received("tagged packet to loopback without filter", tagged) {
		t.Error("packets do not reach the listener without the filter, so this test proves nothing")
	}
}

// TestL3ForwardingDeviceLifetime checks that the device goes away with the
// sockets that the sentry holds, that a device in use is left alone, and that
// the namespace can be reused afterwards.
func TestL3ForwardingDeviceLifetime(t *testing.T) {
	requireRoot(t)
	conf := l3TestConfig()
	_, link := setupL3Uplink(t, conf)
	saved := *link
	sock := mustSetupL3Forwarding(t, link, conf)

	if err := waitL3ForwardingDeviceReleased(l3TestDevice, 100*time.Millisecond); err == nil || !strings.Contains(err.Error(), "in use") {
		t.Errorf("waitL3ForwardingDeviceReleased = %v, want an \"in use\" error", err)
	}
	if _, err := netlink.LinkByName(l3TestDevice); err != nil {
		t.Fatalf("Failed to get the device in use: %v", err)
	}

	sock.Close()
	if err := waitL3ForwardingDeviceReleased(l3TestDevice, l3ForwardingReleaseTimeout); err != nil {
		t.Fatalf("waitL3ForwardingDeviceReleased failed after the last socket was closed: %v", err)
	}
	again := saved
	mustSetupL3Forwarding(t, &again, conf)
}

// TestL3ForwardingRollback checks that a failed setup leaves nothing behind.
func TestL3ForwardingRollback(t *testing.T) {
	requireRoot(t)
	conf := l3TestConfig()
	_, link := setupL3Uplink(t, conf)
	before := l3Snapshot(t)

	uplink, err := netlink.LinkByName("testveth0")
	if err != nil {
		t.Fatalf("Failed to get uplink: %v", err)
	}
	if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: l3TestDevice}}); err != nil {
		t.Fatalf("Failed to create device: %v", err)
	}
	outer, err := netlink.LinkByName(l3TestDevice)
	if err != nil {
		t.Fatalf("Failed to get device: %v", err)
	}
	cu := cleanup.Make(func() {})
	if err := configureL3ForwardingOuter(uplink, outer, link.Addresses, &cu); err != nil {
		t.Fatalf("configureL3ForwardingOuter failed: %v", err)
	}
	if l3Snapshot(t) == before {
		t.Fatal("configureL3ForwardingOuter changed nothing")
	}
	cu.Clean()
	if after := l3Snapshot(t); after != before {
		t.Errorf("uplink state after rollback:\n%s\nwant:\n%s", after, before)
	}
}

func TestL3ForwardingKeepsForeignDevice(t *testing.T) {
	requireRoot(t)
	setupTestNamespace(t)
	createVethPair(t, l3TestDevice)
	if err := waitL3ForwardingDeviceReleased(l3TestDevice, 100*time.Millisecond); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Errorf("waitL3ForwardingDeviceReleased = %v, want an \"already exists\" error", err)
	}
	if _, err := netlink.LinkByName(l3TestDevice); err != nil {
		t.Errorf("Failed to get foreign device: %v", err)
	}
}

func TestCheckL3ForwardingLink(t *testing.T) {
	for _, tc := range []struct {
		name    string
		addrs   []string
		wantErr string
	}{
		{name: "IPv4", addrs: []string{"10.0.0.1/24"}},
		{name: "IPv4 and link-local IPv6", addrs: []string{"10.0.0.1/24", "fe80::1/64"}},
		{name: "dual stack", addrs: []string{"10.0.0.1/24", "2001:db8::1/64"}, wantErr: "only supports IPv4"},
		{name: "no IPv4", addrs: []string{"fe80::1/64"}, wantErr: "no IPv4 address"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			link := sentryapi.FDBasedLink{Name: "eth0"}
			for _, a := range tc.addrs {
				link.Addresses = append(link.Addresses, netip.MustParsePrefix(a))
			}
			err := checkL3ForwardingLink(&link)
			if tc.wantErr == "" && err != nil {
				t.Errorf("checkL3ForwardingLink failed: %v", err)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Errorf("checkL3ForwardingLink = %v, want error containing %q", err, tc.wantErr)
			}
		})
	}
}

func TestL3ForwardingInterface(t *testing.T) {
	def := sentryapi.Route{Destination: netip.MustParsePrefix("0.0.0.0/0"), Gateway: netip.MustParseAddr("10.0.0.254")}
	subnet := sentryapi.Route{Destination: netip.MustParsePrefix("10.0.0.0/24")}
	for _, tc := range []struct {
		name    string
		args    sentryapi.CreateLinksAndRoutesArgs
		want    string
		wantErr string
	}{
		{
			name: "default route in link routes",
			args: sentryapi.CreateLinksAndRoutesArgs{FDBasedLinks: []sentryapi.FDBasedLink{
				{Name: "eth0", Routes: []sentryapi.Route{subnet}},
				{Name: "uplink0", Routes: []sentryapi.Route{subnet, def}},
			}},
			want: "uplink0",
		},
		{
			name: "default route in gateway field",
			args: sentryapi.CreateLinksAndRoutesArgs{
				FDBasedLinks:     []sentryapi.FDBasedLink{{Name: "eth0"}, {Name: "uplink0"}},
				Defaultv4Gateway: sentryapi.DefaultRoute{Name: "uplink0", Route: def},
			},
			want: "uplink0",
		},
		{
			name: "single interface without default route",
			args: sentryapi.CreateLinksAndRoutesArgs{FDBasedLinks: []sentryapi.FDBasedLink{{Name: "net1"}}},
			want: "net1",
		},
		{
			name: "two default routes",
			args: sentryapi.CreateLinksAndRoutesArgs{FDBasedLinks: []sentryapi.FDBasedLink{
				{Name: "eth0", Routes: []sentryapi.Route{def}},
				{Name: "uplink0", Routes: []sentryapi.Route{def}},
			}},
			wantErr: "have an IPv4 default route",
		},
		{
			name:    "several interfaces without default route",
			args:    sentryapi.CreateLinksAndRoutesArgs{FDBasedLinks: []sentryapi.FDBasedLink{{Name: "eth0"}, {Name: "net1"}}},
			wantErr: "no IPv4 default route",
		},
		{name: "no interfaces", wantErr: "no IPv4 default route"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := l3ForwardingInterface(&tc.args)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("l3ForwardingInterface = (%q, %v), want error containing %q", got, err, tc.wantErr)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Errorf("l3ForwardingInterface = (%q, %v), want (%q, nil)", got, err, tc.want)
			}
		})
	}
}
