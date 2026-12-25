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
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"gvisor.dev/gvisor/pkg/cleanup"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/runsc/boot/sentryapi"
	"gvisor.dev/gvisor/runsc/config"
)

// l3ForwardingInnerName is the name of the sandbox end of the veth pair. It is
// alone in its own network namespace, so the name cannot collide.
const l3ForwardingInnerName = "sandbox0"

// l3ForwardingAddr is assigned to the outer device. ARP requests for the
// container's address need a source other than that address, and the netfilter
// REDIRECT target rewrites to the ingress device's address.
var l3ForwardingAddr = netip.MustParsePrefix("169.254.100.1/32")

// l3ForwardingReleaseTimeout is how long to wait for the kernel to remove the
// device of an earlier sandbox.
const l3ForwardingReleaseTimeout = 10 * time.Second

// inNetNS runs fn on a new OS thread in the network namespace ns, or in a new
// network namespace if ns is nil. The thread is never unlocked, so the runtime
// destroys it rather than reusing it in the wrong namespace.
func inNetNS(ns *os.File, fn func() error) error {
	errCh := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		if ns == nil {
			if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
				errCh <- fmt.Errorf("creating network namespace: %w", err)
				return
			}
		} else if err := unix.Setns(int(ns.Fd()), unix.CLONE_NEWNET); err != nil {
			errCh <- fmt.Errorf("joining network namespace: %w", err)
			return
		}
		errCh <- fn()
	}()
	return <-errCh
}

// openCurrentNetNS opens the network namespace of the calling thread.
func openCurrentNetNS() (*os.File, error) {
	return os.Open("/proc/thread-self/ns/net")
}

// l3ForwardingInterface returns the name of the interface with the IPv4 default
// route. Unlike primaryInterface, it also considers default routes that are
// listed among a link's routes, and never guesses between several interfaces,
// since traffic on any other interface bypasses the namespace's rules.
func l3ForwardingInterface(args *sentryapi.CreateLinksAndRoutesArgs) (string, error) {
	name := args.Defaultv4Gateway.Name
	for _, link := range args.FDBasedLinks {
		for _, r := range link.Routes {
			if !r.Destination.IsValid() || !r.Destination.Addr().Is4() || r.Destination.Bits() != 0 {
				continue
			}
			if name != "" && name != link.Name {
				return "", fmt.Errorf("both %q and %q have an IPv4 default route", name, link.Name)
			}
			name = link.Name
		}
	}
	if name != "" {
		if !hasFDBasedLink(args, name) {
			return "", fmt.Errorf("default IPv4 gateway interface %q is not an fd-based link", name)
		}
		return name, nil
	}
	if len(args.FDBasedLinks) == 1 {
		return args.FDBasedLinks[0].Name, nil
	}
	return "", fmt.Errorf("no IPv4 default route on any of %d interfaces", len(args.FDBasedLinks))
}

// checkL3ForwardingLink reports whether link can be used with L3 forwarding.
func checkL3ForwardingLink(link *sentryapi.FDBasedLink) error {
	hasIPv4 := false
	for _, a := range link.Addresses {
		switch addr := a.Addr(); {
		case addr.Is4():
			hasIPv4 = true
		case !addr.IsLinkLocalUnicast():
			// Without forwarding, IPv6 would silently lose connectivity.
			return fmt.Errorf("interface %q has IPv6 address %v, but l3-forwarding-device only supports IPv4", link.Name, addr)
		}
	}
	if !hasIPv4 {
		return fmt.Errorf("interface %q has no IPv4 address", link.Name)
	}
	return nil
}

// setupL3Forwarding connects the sandbox to the network namespace's kernel
// routing instead of directly to the interface of link:
//
//	network namespace                       | inner namespace
//	uplink (container address) <-routes-> outer <-veth-> inner <- AF_PACKET (sentry)
//
// The uplink keeps the container's addresses. Traffic to them is routed to the
// outer device, and proxy ARP answers for the other side in both directions.
// All sandbox traffic on this link then passes the namespace's netfilter hooks
// and routing rules.
//
// The inner device has a namespace of its own because the kernel would
// otherwise receive every packet sent to the sandbox a second time. Only the
// returned sockets keep that namespace alive, so the kernel removes the veth
// pair once the sentry and its FD parking sidecar have exited.
//
// On error, it undoes its changes. After the sandbox exits, the uplink keeps its
// sysctls and lacks its local route, so only another sandbox with the same
// configuration can use the namespace.
//
// It updates link to describe the inner device and returns one AF_PACKET socket
// per channel. The caller must be locked to an OS thread in the container's
// network namespace.
func setupL3Forwarding(link *sentryapi.FDBasedLink, conf *config.Config) ([]*os.File, error) {
	if err := checkL3ForwardingLink(link); err != nil {
		return nil, err
	}
	outerName := conf.L3ForwardingDevice
	uplink, err := netlink.LinkByName(link.Name)
	if err != nil {
		return nil, fmt.Errorf("getting link %q: %w", link.Name, err)
	}

	var innerNS *os.File
	if err := inNetNS(nil, func() (err error) {
		innerNS, err = openCurrentNetNS()
		return err
	}); err != nil {
		return nil, err
	}
	defer innerNS.Close()

	attrs := netlink.NewLinkAttrs()
	attrs.Name = outerName
	attrs.MTU = link.MTU
	if err := netlink.LinkAdd(&netlink.Veth{
		LinkAttrs:     attrs,
		PeerName:      l3ForwardingInnerName,
		PeerNamespace: netlink.NsFd(int(innerNS.Fd())),
	}); err != nil {
		return nil, fmt.Errorf("creating veth pair %q: %w", outerName, err)
	}
	outer, err := netlink.LinkByName(outerName)
	if err != nil {
		return nil, fmt.Errorf("getting link %q: %w", outerName, err)
	}
	cu := cleanup.Make(func() {
		if err := netlink.LinkDel(outer); err != nil {
			log.Warningf("Failed to delete %q: %v", outerName, err)
		}
	})
	defer cu.Clean()

	if err := configureL3ForwardingOuter(uplink, outer, link.Addresses, &cu); err != nil {
		return nil, err
	}

	var files []*os.File
	cu.Add(func() {
		for _, f := range files {
			_ = f.Close()
		}
	})
	if err := inNetNS(innerNS, func() error {
		inner, err := netlink.LinkByName(l3ForwardingInnerName)
		if err != nil {
			return fmt.Errorf("getting link %q: %w", l3ForwardingInnerName, err)
		}
		if err := netlink.LinkSetUp(inner); err != nil {
			return fmt.Errorf("bringing up %q: %w", l3ForwardingInnerName, err)
		}
		iface, err := net.InterfaceByName(l3ForwardingInnerName)
		if err != nil {
			return fmt.Errorf("getting interface %q: %w", l3ForwardingInnerName, err)
		}
		for i := 0; i < link.NumChannels; i++ {
			entry, err := createSocket(*iface, inner, conf.HostGSO)
			if err != nil {
				return fmt.Errorf("creating socket for %q: %w", l3ForwardingInnerName, err)
			}
			files = append(files, entry.deviceFile)
			// All channels use the same device, so this never varies.
			link.GSOMaxSize = entry.gsoMaxSize
		}
		link.LinkAddress = iface.HardwareAddr
		return nil
	}); err != nil {
		return nil, err
	}
	// Static neighbors describe the uplink's segment, not the veth pair.
	link.Neighbors = nil

	cu.Release()
	return files, nil
}

// waitL3ForwardingDeviceReleased waits until the outer device of an earlier
// sandbox in this namespace is gone. The kernel removes it asynchronously after
// a sentry exits, so it may still exist when a sandbox is restored. It returns
// an error if the device belongs to something else or is still in use. Call it
// before collecting the namespace's interfaces, which must not include that
// device.
func waitL3ForwardingDeviceReleased(name string, timeout time.Duration) error {
	for deadline := time.Now().Add(timeout); ; time.Sleep(20 * time.Millisecond) {
		dev, err := netlink.LinkByName(name)
		if err != nil {
			var notFound netlink.LinkNotFoundError
			if errors.As(err, &notFound) {
				return nil
			}
			return fmt.Errorf("getting link %q: %w", name, err)
		}
		ours := false
		if dev.Type() == "veth" {
			addrs, err := netlink.AddrList(dev, netlink.FAMILY_V4)
			if err != nil && !errors.Is(err, unix.ENODEV) {
				return fmt.Errorf("getting addresses of %q: %w", name, err)
			}
			for _, a := range addrs {
				ours = ours || a.IPNet.String() == l3ForwardingAddr.String()
			}
			// The kernel may have removed the device or its address since.
			if !ours && time.Now().Before(deadline) {
				if _, err := netlink.LinkByIndex(dev.Attrs().Index); errors.As(err, new(netlink.LinkNotFoundError)) {
					continue
				}
			}
		}
		if !ours {
			return fmt.Errorf("l3-forwarding-device %q already exists", name)
		}
		if !time.Now().Before(deadline) {
			// Never delete it: a running sandbox would lose its network.
			return fmt.Errorf("l3-forwarding-device %q is in use by another sandbox in this network namespace", name)
		}
	}
}

// configureL3ForwardingOuter routes addrs from uplink to outer and enables
// forwarding between the two devices. It adds functions to cu that undo its
// changes to uplink. Those to outer go away with that device.
func configureL3ForwardingOuter(uplink, outer netlink.Link, addrs []netip.Prefix, cu *cleanup.Cleanup) error {
	uplinkName, outerName := uplink.Attrs().Name, outer.Attrs().Name
	// Restrict what the sandbox can send before the device is up. Without this,
	// the namespace would accept IPv6 router advertisements from the sandbox.
	if err := writeSysctl("ipv6/conf/"+outerName+"/disable_ipv6", "1"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := filterL3ForwardingIngress(outer); err != nil {
		return fmt.Errorf("filtering ingress of %q: %w", outerName, err)
	}
	if err := netlink.AddrAdd(outer, &netlink.Addr{IPNet: prefixIPNet(l3ForwardingAddr)}); err != nil {
		return fmt.Errorf("adding %v to %q: %w", l3ForwardingAddr, outerName, err)
	}

	for _, name := range []string{uplinkName, outerName} {
		for _, s := range []struct{ path, value string }{
			// Forward on these two devices only, not in the whole namespace.
			{"ipv4/conf/" + name + "/forwarding", "1"},
			{"ipv4/conf/" + name + "/proxy_arp", "1"},
			// Linux delays proxy ARP replies by up to 0.8s by default.
			{"ipv4/neigh/" + name + "/proxy_delay", "0"},
		} {
			old, err := os.ReadFile("/proc/sys/net/" + s.path)
			if err != nil {
				return fmt.Errorf("reading sysctl net/%s: %w", s.path, err)
			}
			if err := writeSysctl(s.path, s.value); err != nil {
				return err
			}
			if name == uplinkName {
				cu.Add(func() {
					if err := writeSysctl(s.path, strings.TrimSpace(string(old))); err != nil {
						log.Warningf("Failed to undo: %v", err)
					}
				})
			}
		}
	}
	// Let netfilter rules in this namespace redirect sandbox traffic to a
	// listener on loopback, as they can for a container's own traffic. The
	// ingress filter keeps the sandbox from addressing loopback itself.
	if err := writeSysctl("ipv4/conf/"+outerName+"/route_localnet", "1"); err != nil {
		return err
	}
	if err := netlink.LinkSetUp(outer); err != nil {
		return fmt.Errorf("bringing up %q: %w", outerName, err)
	}

	for _, a := range addrs {
		if !a.Addr().Is4() {
			continue
		}
		dst := prefixIPNet(netip.PrefixFrom(a.Addr(), a.Addr().BitLen()))
		local := &netlink.Route{
			LinkIndex: uplink.Attrs().Index,
			Dst:       dst,
			Src:       dst.IP,
			Table:     unix.RT_TABLE_LOCAL,
			Type:      unix.RTN_LOCAL,
			Scope:     netlink.SCOPE_HOST,
			Protocol:  unix.RTPROT_KERNEL,
		}
		// The address stays on the uplink but must not be delivered locally.
		// The local route is gone already if this namespace is reused.
		if err := netlink.RouteDel(local); err == nil {
			cu.Add(func() {
				if err := netlink.RouteReplace(local); err != nil {
					log.Warningf("Failed to restore local route for %v: %v", dst, err)
				}
			})
		} else if !errors.Is(err, unix.ESRCH) {
			return fmt.Errorf("deleting local route for %v: %w", a.Addr(), err)
		}
		if err := netlink.RouteReplace(&netlink.Route{
			LinkIndex: outer.Attrs().Index,
			Dst:       dst,
			Scope:     netlink.SCOPE_LINK,
		}); err != nil {
			return fmt.Errorf("routing %v to %q: %w", a.Addr(), outerName, err)
		}
	}
	return nil
}

// filterL3ForwardingIngress makes outer accept only ARP and IPv4 from the
// sandbox, and no IPv4 packets from or to loopback addresses.
//
// It runs before netfilter, so it sees the destination that the sandbox chose
// and does not affect rules that redirect sandbox traffic to loopback. The final
// rule also covers VLAN-tagged frames: the kernel handles priority-tagged IPv4
// like untagged IPv4, but the IPv4 filters here do not match it.
func filterL3ForwardingIngress(outer netlink.Link) error {
	index := outer.Attrs().Index
	if err := netlink.QdiscAdd(&netlink.GenericQdisc{
		QdiscAttrs: netlink.QdiscAttrs{
			LinkIndex: index,
			Handle:    netlink.MakeHandle(0xffff, 0),
			Parent:    netlink.HANDLE_CLSACT,
		},
		QdiscType: "clsact",
	}); err != nil {
		return fmt.Errorf("adding clsact qdisc: %w", err)
	}
	loopback := func(offset int32) *netlink.TcU32Sel {
		return &netlink.TcU32Sel{
			Flags: netlink.TC_U32_TERMINAL,
			Nkeys: 1,
			Keys:  []netlink.TcU32Key{{Mask: 0xff000000, Val: 0x7f000000, Off: offset}},
		}
	}
	for i, f := range []struct {
		protocol uint16
		sel      *netlink.TcU32Sel // nil matches everything.
		action   netlink.TcAct
	}{
		{unix.ETH_P_IP, loopback(12 /* source address */), netlink.TC_ACT_SHOT},
		{unix.ETH_P_IP, loopback(16 /* destination address */), netlink.TC_ACT_SHOT},
		{unix.ETH_P_IP, nil, netlink.TC_ACT_OK},
		{unix.ETH_P_ARP, nil, netlink.TC_ACT_OK},
		{unix.ETH_P_ALL, nil, netlink.TC_ACT_SHOT},
	} {
		if err := netlink.FilterAdd(&netlink.U32{
			FilterAttrs: netlink.FilterAttrs{
				LinkIndex: index,
				Parent:    netlink.HANDLE_MIN_INGRESS,
				Priority:  uint16(i + 1),
				Protocol:  f.protocol,
			},
			Sel:     f.sel,
			Actions: []netlink.Action{&netlink.GenericAction{ActionAttrs: netlink.ActionAttrs{Action: f.action}}},
		}); err != nil {
			return fmt.Errorf("adding filter %d: %w", i+1, err)
		}
	}
	return nil
}

// writeSysctl sets a sysctl below net in the calling thread's network namespace.
func writeSysctl(path, value string) error {
	if err := os.WriteFile("/proc/sys/net/"+path, []byte(value), 0); err != nil {
		return fmt.Errorf("setting sysctl net/%s: %w", path, err)
	}
	return nil
}
