//go:build linux

package datapath

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

func (f *kernelFixture) reopenDuringUDP(t *testing.T, namespace string, options Options) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := serviceCommand(ctx, namespace, "udp-client", f.paths[f.local["a"]])
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if startErr := cmd.Start(); startErr != nil {
		t.Fatal(startErr)
	}
	t.Cleanup(func() { cancel(); _ = cmd.Wait() })
	scanner := bufio.NewScanner(stdout)
	if !scanner.Scan() || scanner.Text() != "NPM_CONNECTED" {
		t.Fatalf("continuous UDP did not connect: %s %v", scanner.Text(), scanner.Err())
	}
	if closeErr := f.b.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	f.b, err = openBackend(options)
	if err != nil {
		t.Fatal(err)
	}
	if err := stdin.Close(); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		var output strings.Builder
		for scanner.Scan() {
			fmt.Fprintln(&output, scanner.Text())
		}
		t.Fatalf("continuous Service UDP across reopen: %s %v", output.String(), err)
	}
}

func runServiceUDP(t *testing.T, role string) {
	t.Helper()
	if role == "udp-push-server" || role == "udp-push-client" {
		runServiceUDPPush(t, role)
		return
	}
	if role == "udp-server" {
		runServiceUDPServer(t)
		return
	}
	connection, err := net.DialTimeout("udp4", "198.51.100.10:81", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = connection.Close() }()
	stop := make(chan struct{})
	go func() { _, _ = io.Copy(io.Discard, os.Stdin); close(stop) }()
	for count := 0; ; count++ {
		select {
		case <-stop:
			return
		default:
		}
		if err := connection.SetDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := connection.Write([]byte("npm-flow")); err != nil {
			t.Fatal(err)
		}
		var reply [32]byte
		n, err := connection.Read(reply[:])
		if err != nil || string(reply[:n]) != "npm-flow" {
			t.Fatalf("lost UDP packet during pinned reopen: %q %v", reply[:n], err)
		}
		if count == 0 {
			fmt.Println("NPM_CONNECTED")
		}
	}
}

func runServiceUDPServer(t *testing.T) {
	t.Helper()
	connection, err := net.ListenPacket("udp4", "10.0.1.2:8081")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = connection.Close() }()
	fmt.Println("NPM_READY")
	var buffer [32]byte
	for {
		n, addr, err := connection.ReadFrom(buffer[:])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := connection.WriteTo(buffer[:n], addr); err != nil {
			t.Fatal(err)
		}
	}
}
