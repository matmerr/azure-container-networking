//go:build linux

package datapath

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Azure/azure-container-networking/npm/v3/internal/policy"
	"github.com/cilium/ebpf/link"
	"k8s.io/apimachinery/pkg/types"
)

func TestKernelLoopbackBypassesPolicyAndUnknownBindings(t *testing.T) {
	f := serviceFixture(t)
	for _, addresses := range [][2]string{{"127.1.2.3", "127.9.8.7"}, {"::1", "::1"}} {
		packet := testPacket(addresses[0], addresses[1], 6, 12345, 9090)
		for _, uid := range []string{"a", "unknown"} {
			f.run(t, types.UID(uid), policy.Egress, packet, allow)
			f.run(t, types.UID(uid), policy.Ingress, packet, allow)
		}
	}
	f.apply(t)
	f.run(t, "a", policy.Egress, testPacket("127.0.0.1", "10.0.0.2", 6, 12345, 80), deny)
	f.run(t, "a", policy.Ingress, testPacket("10.0.0.2", "127.0.0.1", 6, 80, 12345), deny)
}

func TestKernelLoopbackActualSockets(t *testing.T) {
	f := serviceFixture(t)
	for i, name := range hookPrograms {
		l, err := link.AttachCgroup(link.CgroupOptions{
			Path: filepath.Dir(f.unknown), Attach: hookTypes[i], Program: f.b.collection.Programs[name],
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := l.Close(); err != nil {
				t.Error(err)
			}
		})
	}
	// No Apply and an unknown cgroup model startup before discovery/publication.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run", "^TestKernelLoopbackSocketHelper$") // #nosec G204 -- This test executable.
	cmd.Env = append(os.Environ(), "NPM_LOOPBACK_HELPER=1", "NPM_SERVICE_CGROUP="+f.unknown)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("actual namespace loopback: %s %v", output, err)
	}
}

func TestKernelLoopbackSocketHelper(t *testing.T) {
	if os.Getenv("NPM_LOOPBACK_HELPER") != "1" {
		t.Skip("subprocess helper")
	}
	isolatedNetworkNamespace(t)
	runNetworkCommand(t, "ip", "link", "set", "lo", "up")
	if err := moveToCgroup(os.Getenv("NPM_SERVICE_CGROUP")); err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{"127.0.0.1:0", "[::1]:0"} {
		checkLoopbackSocket(t, address)
	}
}

func checkLoopbackSocket(t *testing.T, address string) {
	t.Helper()
	addr, err := net.ResolveTCPAddr("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.ListenTCP("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	if deadlineErr := listener.SetDeadline(time.Now().Add(2 * time.Second)); deadlineErr != nil {
		t.Fatal(deadlineErr)
	}
	done := make(chan error, 1)
	payload := strings.Repeat("loopback-ok", 16384)
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr != nil {
			done <- acceptErr
			return
		}
		_, writeErr := io.WriteString(connection, payload)
		done <- errors.Join(writeErr, connection.Close())
	}()
	connection, err := net.DialTimeout("tcp", listener.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = connection.Close() }()
	if deadlineErr := connection.SetReadDeadline(time.Now().Add(2 * time.Second)); deadlineErr != nil {
		t.Fatal(deadlineErr)
	}
	data, err := io.ReadAll(connection)
	if err != nil || string(data) != payload {
		t.Fatalf("%s reply length=%d/%d err=%v", address, len(data), len(payload), err)
	}
	if serverErr := <-done; serverErr != nil {
		t.Fatal(serverErr)
	}
}
