//go:build linux

package datapath

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/Azure/azure-container-networking/npm/v3/internal/policy"
)

type pushProcess struct {
	input  io.Writer
	output *bufio.Scanner
}

func TestKernelActualServerPushSurvivesPublicationButNotRevocation(t *testing.T) {
	isolatedNetworkNamespace(t)
	f := serviceFixture(t)
	setServicePolicy(f)
	egress, ingress := f.s.Classes[1], f.s.Classes[2]
	egress.Egress = append(egress.Egress, policy.Rule{GroupID: 5, Protocol: 17, NamedPortID: 9})
	ingress.Ingress = append(ingress.Ingress, policy.Rule{GroupID: 6, Protocol: 17, FirstPort: 8081, LastPort: 8081})
	f.s.Classes[1], f.s.Classes[2] = egress, ingress
	f.s.NamedPorts[policy.NamedPortKey{IdentityID: 22, NameID: 9, Protocol: 17}] = 8081
	_ = openServiceNetwork(t, f)
	clientNS, serverNS := serviceNetwork(t, f)
	f.apply(t, "10.0.0.254", "10.0.1.254")
	server := startPushProcess(t, serverNS, "udp-push-server", f.paths[f.local["b"]], "NPM_READY")
	client := startPushProcess(t, clientNS, "udp-push-client", f.paths[f.local["a"]], "NPM_CONNECTED")
	// No more client packets are sent after the single initial datagram.
	f.apply(t, "10.0.0.254", "10.0.1.254")
	server.command(t, "send", "NPM_SENT")
	client.command(t, "expect", "NPM_RECEIVED")
	f.s.Groups[5] = policy.Group{Identities: []uint32{99}}
	f.apply(t, "10.0.0.254", "10.0.1.254")
	server.command(t, "revoked", "NPM_SENT")
	client.command(t, "deny", "NPM_DENIED")
	f.s.Groups[5] = policy.Group{Identities: []uint32{22}}
	f.apply(t, "10.0.0.254", "10.0.1.254")
	server.command(t, "send", "NPM_SENT")
	client.command(t, "expect", "NPM_RECEIVED")
}

func startPushProcess(t *testing.T, namespace, role, cgroup, marker string) *pushProcess {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	cmd := serviceCommand(ctx, namespace, role, cgroup)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if startErr := cmd.Start(); startErr != nil {
		cancel()
		t.Fatal(startErr)
	}
	t.Cleanup(func() { cancel(); _ = cmd.Wait() })
	process := &pushProcess{input: stdin, output: bufio.NewScanner(stdout)}
	process.wait(t, marker)
	return process
}

func (p *pushProcess) command(t *testing.T, command, marker string) {
	t.Helper()
	if _, err := fmt.Fprintln(p.input, command); err != nil {
		t.Fatal(err)
	}
	p.wait(t, marker)
}

func (p *pushProcess) wait(t *testing.T, marker string) {
	t.Helper()
	if !p.output.Scan() || p.output.Text() != marker {
		t.Fatalf("push process expected %s, got %q: %v", marker, p.output.Text(), p.output.Err())
	}
}

func runServiceUDPPush(t *testing.T, role string) {
	t.Helper()
	if role == "udp-push-server" {
		runPushServer(t)
		return
	}
	connection, err := net.DialTimeout("udp4", "198.51.100.10:81", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = connection.Close() }()
	if _, writeErr := connection.Write([]byte("npm-flow")); writeErr != nil {
		t.Fatal(writeErr)
	}
	readPush(t, connection, false)
	fmt.Println("NPM_CONNECTED")
	scanner := bufio.NewScanner(os.Stdin)
	for scanner.Scan() {
		deny := scanner.Text() == "deny"
		readPush(t, connection, deny)
		if deny {
			fmt.Println("NPM_DENIED")
		} else {
			fmt.Println("NPM_RECEIVED")
		}
	}
}

func readPush(t *testing.T, connection net.Conn, deny bool) {
	t.Helper()
	if err := connection.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	var data [32]byte
	n, err := connection.Read(data[:])
	if deny {
		var networkError net.Error
		if !errors.As(err, &networkError) || !networkError.Timeout() {
			t.Fatalf("revoked original forward policy delivered push: %q err=%v", data[:n], err)
		}
		return
	}
	if err != nil || string(data[:n]) != "npm-flow" {
		t.Fatalf("allowed server push was lost: %q err=%v", data[:n], err)
	}
}

func runPushServer(t *testing.T) {
	t.Helper()
	connection, err := net.ListenPacket("udp4", "10.0.1.2:8081")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = connection.Close() }()
	fmt.Println("NPM_READY")
	var data [32]byte
	n, peer, err := connection.ReadFrom(data[:])
	if err != nil {
		t.Fatal(err)
	}
	if _, writeErr := connection.WriteTo(data[:n], peer); writeErr != nil {
		t.Fatal(writeErr)
	}
	scanner := bufio.NewScanner(os.Stdin)
	for scanner.Scan() {
		if _, writeErr := connection.WriteTo([]byte("npm-flow"), peer); writeErr != nil && scanner.Text() != "revoked" {
			t.Fatal(writeErr)
		}
		fmt.Println("NPM_SENT")
	}
}
