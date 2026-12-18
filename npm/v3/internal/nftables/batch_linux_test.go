//go:build linux

package nftables

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"testing"

	"github.com/Azure/azure-container-networking/npm/v3/internal/dataplane"
	nft "github.com/google/nftables"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

func TestKernelTwentyThousandPodAtomicBatch(t *testing.T) {
	isolatedKernel(t)
	ctx := context.Background()
	lifecycle, err := NewDriver(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	d := lifecycle.(*driver)
	b, err := d.Open(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = b.Close() }()
	before, err := d.Inspect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	assertSocketSizeFailurePreservesGuard(t, d, before)
	if budgetErr := d.kernel.publish(ctx, oversizedBatchPlan(), true); !errors.Is(budgetErr, ErrBatchBudget) {
		t.Fatalf("oversized atomic revision was not refused: %v", budgetErr)
	}
	after, err := d.Inspect(ctx)
	if err != nil || after.Fingerprint != before.Fingerprint {
		t.Fatalf("batch budget refusal changed guard: %+v %v", after, err)
	}
	for _, dense := range []bool{false, true} {
		state := twentyThousandState(dense)
		if applyErr := b.Apply(ctx, state); applyErr != nil {
			t.Fatalf("dense=%t: 20k publication failed: %v", dense, applyErr)
		}
		installed, inspectErr := d.Inspect(ctx)
		if inspectErr != nil || installed.Ownership != dataplane.InstallationCompatible || installed.Coverage != dataplane.CoveragePolicy {
			t.Fatalf("dense=%t: 20k adoption failed: %+v %v", dense, installed, inspectErr)
		}
		if os.Getenv("NPM_NFTABLES_NFT_CLI_TEST") == "1" {
			requireNFTVersion(t)
			runNFTDumps(t)
		}
		t.Logf("dense=%t: published and verified 20k peers, 80 local pods, %d groups", dense, len(state.Policy.Groups))
		recordBatchProfiles(t, dense)
	}
}

func recordBatchProfiles(t *testing.T, dense bool) {
	t.Helper()
	directory := os.Getenv("NPM_NFTABLES_PROFILE_DIR")
	if directory == "" {
		return
	}
	if !filepath.IsLocal(directory) {
		t.Fatal("profile directory must be relative to the test working directory")
	}
	if err := os.MkdirAll(directory, 0o750); err != nil {
		t.Fatal(err)
	}
	runtime.GC()
	for _, name := range []string{"heap", "allocs", "goroutine"} {
		file, err := os.Create(filepath.Join(directory, fmt.Sprintf("batch-%t-%s.pprof", dense, name)))
		if err != nil {
			t.Fatal(err)
		}
		writeErr := pprof.Lookup(name).WriteTo(file, 0)
		closeErr := file.Close()
		if writeErr != nil || closeErr != nil {
			t.Fatalf("write %s profile: %v %v", name, writeErr, closeErr)
		}
	}
}

func assertSocketSizeFailurePreservesGuard(t *testing.T, d *driver, before dataplane.Installation) {
	t.Helper()
	plan := requirePlan(t, twentyThousandState(false))
	if err := seal(plan, d.config, false); err != nil {
		t.Fatal(err)
	}
	conn, err := nft.New(nft.WithSockOptions(func(socket *netlink.Conn) error {
		return socket.SetWriteBuffer(32 << 10)
	}))
	if err != nil {
		t.Fatal(err)
	}
	if queueErr := queuePublication(conn, plan, true); queueErr != nil {
		t.Fatal(queueErr)
	}
	if flushErr := conn.Flush(); !errors.Is(flushErr, unix.EMSGSIZE) {
		t.Fatalf("small socket must reproduce EMSGSIZE: %v", flushErr)
	}
	after, err := d.Inspect(context.Background())
	if err != nil || after.Fingerprint != before.Fingerprint {
		t.Fatalf("EMSGSIZE partially changed enforcement: %+v %v", after, err)
	}
}
