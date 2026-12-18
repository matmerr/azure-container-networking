// Package diagnostics exposes node-local readiness, status and Go profiles.
package diagnostics

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/pprof"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

var (
	errLoopbackAddress = errors.New("diagnostics requires a literal loopback IP")
	errNumericPort     = errors.New("diagnostics requires a numeric port between 0 and 65535")
	errCallbacks       = errors.New("readiness and status callbacks are required")
)

type Server struct {
	http     *http.Server
	listener net.Listener
	done     chan struct{}
	err      error
}

// Start only accepts literal loopback addresses. Profiling endpoints must not
// be exposed through a wildcard bind or an unauthenticated Kubernetes Service.
func Start(address string, ready func() error, status func() (any, error)) (*Server, error) {
	if err := ValidateAddress(address); err != nil {
		return nil, err
	}
	if ready == nil || status == nil {
		return nil, errCallbacks
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return nil, fmt.Errorf("listen for diagnostics: %w", err)
	}
	return serve(listener, ready, status), nil
}

// ValidateAddress rejects public or ambiguous profiling binds before callers change kernel enforcement.
func ValidateAddress(address string) error {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("diagnostics address: %w", err)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.Unmap().IsLoopback() || ip.Zone() != "" {
		return fmt.Errorf("%w, got %q", errLoopbackAddress, host)
	}
	number, err := strconv.Atoi(port)
	if err != nil || number < 0 || number > 65535 {
		return errNumericPort
	}
	return nil
}

func serve(listener net.Listener, ready func() error, status func() (any, error)) *Server {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if err := ready(); err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ready\n"))
	})
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, _ *http.Request) {
		value, err := status()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		data, err := json.Marshal(value)
		if err != nil {
			http.Error(w, fmt.Sprintf("encode status: %v", err), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(append(data, '\n'))
	})
	mux.HandleFunc("GET /debug/pprof/", profileDuration(pprof.Index, 30))
	mux.HandleFunc("GET /debug/pprof/cmdline", pprof.Cmdline)
	profiling := make(chan struct{}, 1)
	mux.HandleFunc("GET /debug/pprof/profile", boundedProfile(pprof.Profile, 30, profiling))
	mux.HandleFunc("GET /debug/pprof/symbol", pprof.Symbol)
	mux.HandleFunc("GET /debug/pprof/trace", boundedProfile(pprof.Trace, 5, profiling))
	server := &Server{
		http: &http.Server{
			Handler: localRequests(mux), ReadHeaderTimeout: 5 * time.Second,
			IdleTimeout: time.Minute, MaxHeaderBytes: 16 << 10,
		},
		listener: listener, done: make(chan struct{}),
	}
	go func() {
		defer close(server.done)
		if err := server.http.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
			server.err = err
		}
	}()
	return server
}

func localRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.Host)
		ip, parseErr := netip.ParseAddr(host)
		if err != nil || parseErr != nil || !ip.Unmap().IsLoopback() ||
			strings.EqualFold(r.Header.Get("Sec-Fetch-Site"), "cross-site") ||
			(r.Header.Get("Origin") != "" && r.Header.Get("Origin") != "http://"+r.Host) {
			http.Error(w, "node-local requests only", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func boundedProfile(handler http.HandlerFunc, maximum int, active chan struct{}) http.HandlerFunc {
	return profileDuration(func(w http.ResponseWriter, r *http.Request) {
		select {
		case active <- struct{}{}:
			defer func() { <-active }()
		default:
			http.Error(w, "a CPU profile or trace is already running", http.StatusTooManyRequests)
			return
		}
		handler(w, r)
	}, maximum)
}

func profileDuration(handler http.HandlerFunc, maximum int) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if value := r.URL.Query().Get("seconds"); value != "" {
			seconds, err := strconv.Atoi(value)
			if err != nil || seconds < 1 || seconds > maximum {
				http.Error(w, fmt.Sprintf("seconds must be between 1 and %d", maximum), http.StatusBadRequest)
				return
			}
		}
		handler(w, r)
	}
}

func (s *Server) Address() string { return s.listener.Addr().String() }

func (s *Server) Done() <-chan struct{} { return s.done }

func (s *Server) Wait() error {
	<-s.done
	return s.err
}

func (s *Server) Shutdown(ctx context.Context) error {
	err := s.http.Shutdown(ctx)
	if err != nil {
		err = errors.Join(err, s.http.Close())
	}
	return errors.Join(err, s.Wait())
}
