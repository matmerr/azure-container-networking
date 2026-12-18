//go:build linux

package datapath

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Azure/azure-container-networking/npm/v3/internal/policy"
)

func runNetworkCommand(t *testing.T, name string, args ...string) {
	t.Helper()
	if output, err := exec.Command(name, args...).CombinedOutput(); err != nil {
		t.Fatalf("%s %v: %s: %v", name, args, output, err)
	}
}

func serviceNetwork(t *testing.T, f *kernelFixture) (client, server string) {
	t.Helper()
	client, server = fmt.Sprintf("npm-svc-c-%d", os.Getpid()), fmt.Sprintf("npm-svc-b-%d", os.Getpid())
	for i, ns := range []string{client, server} {
		runNetworkCommand(t, "ip", "netns", "add", ns)
		t.Cleanup(func() { runNetworkCommand(t, "ip", "netns", "del", ns) })
		host, peer := fmt.Sprintf("test%d", i), fmt.Sprintf("peer%d", i)
		runNetworkCommand(t, "ip", "link", "add", host, "type", "veth", "peer", "name", peer)
		runNetworkCommand(t, "ip", "link", "set", peer, "netns", ns)
		runNetworkCommand(t, "ip", "address", "add", fmt.Sprintf("10.0.%d.254/24", i), "dev", host)
		runNetworkCommand(t, "ip", "link", "set", host, "up")
		runNetworkCommand(t, "ip", "-n", ns, "address", "add", fmt.Sprintf("10.0.%d.%d/24", i, i+1), "dev", peer)
		runNetworkCommand(t, "ip", "-n", ns, "link", "set", peer, "up")
		runNetworkCommand(t, "ip", "-n", ns, "link", "set", "lo", "up")
		runNetworkCommand(t, "ip", "-n", ns, "route", "add", "default", "via", fmt.Sprintf("10.0.%d.254", i))
	}
	if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	runNetworkCommand(t, "iptables", "-t", "nat", "-A", "PREROUTING", "-d", "198.51.100.10",
		"-p", "tcp", "--dport", "80", "-j", "DNAT", "--to-destination", "10.0.1.2:8080")
	runNetworkCommand(t, "iptables", "-t", "nat", "-A", "PREROUTING", "-d", "198.51.100.10",
		"-p", "udp", "--dport", "81", "-j", "DNAT", "--to-destination", "10.0.1.2:8081")
	pod := f.s.Pods["b"]
	pod.Addresses = []netip.Addr{netip.MustParseAddr("10.0.1.2")}
	f.s.Pods["b"] = pod
	delete(f.s.Addresses, netip.MustParseAddr("10.0.0.2"))
	f.s.Addresses[pod.Addresses[0]] = pod.IdentityID
	return client, server
}

func openServiceNetwork(t *testing.T, f *kernelFixture) Options {
	t.Helper()
	parent := os.Getenv("NPM_V3_KERNEL_PIN_ROOT")
	if parent == "" {
		t.Fatal("NPM_V3_KERNEL_PIN_ROOT is required for disposable socket-test pins")
	}
	options := Options{
		PinPath:    filepath.Join(parent, fmt.Sprintf("npm-v3-sockets-%d", os.Getpid())),
		CgroupRoot: filepath.Dir(f.unknown), HostNetfilterPath: true, ServiceProxyMode: ServiceProxyIPTables,
		PodCIDRs: f.b.options.PodCIDRs, ConntrackEntries: 64,
	}
	t.Cleanup(func() {
		if err := f.b.Close(); err != nil {
			t.Error(err)
		}
		if err := os.RemoveAll(options.PinPath); err != nil {
			t.Error(err)
		}
	})
	if err := f.b.Close(); err != nil {
		t.Fatal(err)
	}
	b, err := openBackend(options)
	if err != nil {
		t.Fatal(err)
	}
	f.b = b
	for uid, id := range f.local {
		if err := b.Bind(uid, id); err != nil {
			t.Fatal(err)
		}
	}
	return options
}

func serviceCommand(ctx context.Context, namespace, role, cgroup string) *exec.Cmd {
	// #nosec G204 -- The executable is this test binary in a freshly created test netns.
	cmd := exec.CommandContext(ctx, "nsenter", "--net=/run/netns/"+namespace, "--", os.Args[0],
		"-test.run", "^TestKernelServiceNetworkHelper$")
	cmd.Env = append(os.Environ(), "NPM_SERVICE_HELPER="+role, "NPM_SERVICE_CGROUP="+cgroup)
	return cmd
}

func startServiceServer(t *testing.T, namespace, cgroup, role string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	server := serviceCommand(ctx, namespace, role, cgroup)
	server.Stderr = os.Stderr
	stdout, err := server.StdoutPipe()
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	if err := server.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); _ = server.Wait() })
	scanner := bufio.NewScanner(stdout)
	var output strings.Builder
	for scanner.Scan() {
		if scanner.Text() == "NPM_READY" {
			return
		}
		fmt.Fprintln(&output, scanner.Text())
	}
	t.Fatalf("server not ready: %s: %v", output.String(), scanner.Err())
}

func TestKernelServiceActualDNAT(t *testing.T) {
	isolatedNetworkNamespace(t)
	f := serviceFixture(t)
	setServicePolicy(f)
	egress, ingress := f.s.Classes[1], f.s.Classes[2]
	egress.Egress = append(egress.Egress, policy.Rule{GroupID: 5, Protocol: 17, NamedPortID: 9})
	ingress.Ingress = append(ingress.Ingress, policy.Rule{GroupID: 6, Protocol: 17, FirstPort: 8081, LastPort: 8081})
	f.s.Classes[1], f.s.Classes[2] = egress, ingress
	f.s.NamedPorts[policy.NamedPortKey{IdentityID: 22, NameID: 9, Protocol: 17}] = 8081
	options := openServiceNetwork(t, f)
	client, server := serviceNetwork(t, f)
	f.apply(t, "10.0.0.254", "10.0.1.254")
	startServiceServer(t, server, f.paths[f.local["b"]], "server")
	startServiceServer(t, server, f.paths[f.local["b"]], "udp-server")
	f.reopenDuringUDP(t, client, options)
	for _, role := range []string{"client", "denied"} {
		if role == "denied" {
			f.s.Groups[5] = policy.Group{Identities: []uint32{99}}
			f.apply(t, "10.0.0.254", "10.0.1.254")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		cmd := serviceCommand(ctx, client, role, f.paths[f.local["a"]])
		output, err := cmd.CombinedOutput()
		cancel()
		if err != nil {
			t.Fatalf("%s through actual DNAT: %s: %v", role, output, err)
		}
	}
}

func TestKernelServiceNetworkHelper(t *testing.T) {
	role := os.Getenv("NPM_SERVICE_HELPER")
	if role == "" {
		t.Skip("subprocess helper")
	}
	if err := moveToCgroup(os.Getenv("NPM_SERVICE_CGROUP")); err != nil {
		t.Fatal(err)
	}
	if strings.HasPrefix(role, "udp-") {
		runServiceUDP(t, role)
		return
	}
	if role != "server" {
		connection, err := net.DialTimeout("tcp4", "198.51.100.10:80", time.Second)
		if role == "denied" {
			if err == nil {
				_ = connection.Close()
				t.Fatal("revoked backend selector connected through Service")
			}

			return
		}
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = connection.Close() }()
		if deadlineErr := connection.SetDeadline(time.Now().Add(time.Second)); deadlineErr != nil {
			t.Fatal(deadlineErr)
		}
		data, err := io.ReadAll(connection)
		if err != nil || strings.TrimSpace(string(data)) != "service-ok" {
			t.Fatalf("reply: %q %v", data, err)
		}
		return
	}
	listener, err := net.Listen("tcp4", "10.0.1.2:8080")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	fmt.Println("NPM_READY")
	for {
		connection, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(connection, "service-ok\n")
		_ = connection.Close()
	}
}
