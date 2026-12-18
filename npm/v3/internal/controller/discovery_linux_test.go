package controller

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/fsnotify/fsnotify"
	"k8s.io/apimachinery/pkg/types"
)

func TestPodCgroupDirectoryUID(t *testing.T) {
	uid := "61384aa5-3901-47eb-ac0a-70098a6440b6"
	for _, name := range []string{
		"pod" + uid,
		"kubepods-pod61384aa5_3901_47eb_ac0a_70098a6440b6.slice",
		"kubelet-kubepods-burstable-pod61384aa5_3901_47eb_ac0a_70098a6440b6.slice",
	} {
		got, ok := directoryUID(name)
		if !ok || string(got) != uid {
			t.Errorf("%s: got %q, %v", name, got, ok)
		}
	}
	for _, name := range []string{"kubepods.slice", "podinvalid.slice", "pod" + uid + ".slice.extra", "cri-containerd-aabb.scope"} {
		if _, ok := directoryUID(name); ok {
			t.Errorf("non-pod directory was accepted: %s", name)
		}
	}
	hash := "aabbccddaabbccddaabbccddaabbccdd"
	if got, ok := directoryUID("kubepods-pod" + hash + ".slice"); !ok || string(got) != hash {
		t.Fatal("static pod hash was not recognized")
	}
}

func TestCgroupDiscoveryTracksLifecycleWithoutWatchingContainerDirectories(t *testing.T) {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	observer := &CgroupObserver{
		root: root, watcher: watcher, changes: make(chan struct{}, 1),
		errors: make(chan error, 1), done: make(chan struct{}),
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if startErr := observer.Start(ctx); startErr != nil {
		t.Fatal(startErr)
	}
	t.Cleanup(func() {
		if closeErr := observer.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})
	uid := types.UID("61384aa5-3901-47eb-ac0a-70098a6440b6")
	path := filepath.Join(root, "pod"+string(uid))
	if mkdirErr := os.Mkdir(path, 0o755); mkdirErr != nil {
		t.Fatal(mkdirErr)
	}
	awaitDiscoveryChange(ctx, t, observer)
	groups, err := observer.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if groups[uid].CgroupID == 0 || groups[uid].CgroupPath != path {
		t.Fatalf("missing cgroup identity: %+v", groups)
	}
	delete(groups, uid)
	groups, err = observer.Snapshot()
	if err != nil || len(groups) != 1 {
		t.Fatal("snapshot mutation escaped into observer", err)
	}
	if got := watcher.WatchList(); len(got) != 1 || got[0] != root {
		t.Fatalf("observer should only watch pod parents, not per-container directories: %v", got)
	}
	if removeErr := os.Remove(path); removeErr != nil {
		t.Fatal(removeErr)
	}
	awaitDiscoveryChange(ctx, t, observer)
	groups, err = observer.Snapshot()
	if err != nil || len(groups) != 0 {
		t.Fatalf("deleted workload retained: %+v, %v", groups, err)
	}
}

func awaitDiscoveryChange(ctx context.Context, t *testing.T, observer *CgroupObserver) {
	t.Helper()
	select {
	case <-observer.Changes():
	case err := <-observer.Errors():
		t.Fatal(err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

func TestCgroupObserverRejectsNonCgroupFilesystem(t *testing.T) {
	observer, err := NewCgroupObserver(t.TempDir())
	if observer != nil {
		_ = observer.Close()
	}
	if err == nil {
		t.Fatal("ordinary filesystem accepted as a cgroup-v2 root")
	}
}

func TestCgroupRootDiscovery(t *testing.T) {
	root := t.TempDir()
	if _, err := FindCgroupRoot(root); err == nil {
		t.Fatal("missing pod hierarchy was accepted")
	}
	expected := filepath.Join(root, "kubelet.slice", "kubelet-kubepods.slice")
	if err := os.MkdirAll(expected, 0o755); err != nil {
		t.Fatal(err)
	}
	if got, err := FindCgroupRoot(root); err != nil || got != expected {
		t.Fatalf("kind hierarchy: got %q, %v", got, err)
	}
	if err := os.Mkdir(filepath.Join(root, "kubepods.slice"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := FindCgroupRoot(root); err == nil {
		t.Fatal("ambiguous roots were silently resolved")
	}
}

func TestCgroupObserverRejectsDuplicatePodOwners(t *testing.T) {
	root := t.TempDir()
	uid := "61384aa5-3901-47eb-ac0a-70098a6440b6"
	for _, parent := range []string{"besteffort", "burstable"} {
		if err := os.MkdirAll(filepath.Join(root, parent, "pod"+uid), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		t.Fatal(err)
	}
	defer watcher.Close()
	observer := &CgroupObserver{root: root, watcher: watcher}
	if _, err := observer.scan(); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ambiguous pod ownership was accepted: %v", err)
	}
}
