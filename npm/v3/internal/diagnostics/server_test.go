package diagnostics

import (
	"context"
	"errors"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

var errInitialPolicy = errors.New("initial policy has not been applied")

func TestServerReadinessProfilesAndLifecycle(t *testing.T) {
	var ready atomic.Bool
	server, err := Start("127.0.0.1:0", func() error {
		if !ready.Load() {
			return errInitialPolicy
		}
		return nil
	}, func() (any, error) { return map[string]int{"generation": 1}, nil })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if shutdownErr := server.Shutdown(ctx); shutdownErr != nil {
			t.Error(shutdownErr)
		}
	})
	check := func(path string, want int) {
		t.Helper()
		request, requestErr := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+server.Address()+path, http.NoBody)
		if requestErr != nil {
			t.Fatal(requestErr)
		}
		response, requestErr := http.DefaultClient.Do(request)
		if requestErr != nil {
			t.Fatal(requestErr)
		}
		defer response.Body.Close()
		if _, copyErr := io.Copy(io.Discard, response.Body); copyErr != nil {
			t.Fatal(copyErr)
		}
		if response.StatusCode != want {
			t.Fatalf("%s: got %d, want %d", path, response.StatusCode, want)
		}
	}
	check("/readyz", http.StatusServiceUnavailable)
	ready.Store(true)
	check("/readyz", http.StatusOK)
	check("/status", http.StatusOK)
	check("/debug/pprof/heap?debug=1", http.StatusOK)
	check("/debug/pprof/goroutine?debug=1", http.StatusOK)
	check("/not-a-route", http.StatusNotFound)
	check("/debug/pprof/profile?seconds=999", http.StatusBadRequest)
	check("/debug/pprof/heap?seconds=999", http.StatusBadRequest)
	check("/debug/pprof/trace?seconds=6", http.StatusBadRequest)
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+server.Address()+"/debug/pprof/heap", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	request.Host = "attacker.example:6060"
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("foreign Host was accepted: %d", response.StatusCode)
	}
	if err := server.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-server.Done():
	default:
		t.Fatal("diagnostics goroutine did not terminate")
	}
}

func TestRejectPublicProfilingAddress(t *testing.T) {
	for _, address := range []string{"0.0.0.0:6060", "[::]:6060", "localhost:6060", ":6060", "127.0.0.1", "127.0.0.1:http", "127.0.0.1:"} {
		if server, err := Start(address, func() error { return nil }, func() (any, error) { return nil, nil }); err == nil {
			_ = server.Shutdown(t.Context())
			t.Errorf("accepted unsafe or ambiguous address %q", address)
		}
	}
}

func TestStatusEncodingFailureIsVisible(t *testing.T) {
	server, err := Start("127.0.0.1:0", func() error { return nil }, func() (any, error) { return make(chan int), nil })
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if shutdownErr := server.Shutdown(t.Context()); shutdownErr != nil {
			t.Error(shutdownErr)
		}
	}()
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+server.Address()+"/status", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusInternalServerError {
		t.Fatalf("invalid status looked successful: %d", response.StatusCode)
	}
}
