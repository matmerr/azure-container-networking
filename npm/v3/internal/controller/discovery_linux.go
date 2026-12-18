package controller

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/Azure/azure-container-networking/npm/v3/internal/dataplane"
	"github.com/fsnotify/fsnotify"
	"golang.org/x/sys/unix"
	"k8s.io/apimachinery/pkg/types"
)

var podDirectory = regexp.MustCompile(`(?:^|-)pod([0-9a-f]{8}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{12}|[0-9a-f]{32})(?:\.slice)?$`)

var (
	errAmbiguousRoot   = errors.New("multiple Kubernetes pod cgroup roots; set --cgroup-root explicitly")
	errMissingRoot     = errors.New("no Kubernetes pod cgroup root found; set --cgroup-root explicitly")
	errPlatform        = errors.New("inode-based cgroup discovery requires a 64-bit Linux platform")
	errRelativeRoot    = errors.New("pod cgroup root must be absolute")
	errCgroupVersion   = errors.New("the eBPF workload observer requires cgroup v2")
	errObserverStarted = errors.New("cgroup observer cannot be started twice or after closing")
	errObserverOffline = errors.New("cgroup observer is not running")
	errDuplicateOwner  = errors.New("multiple cgroups claim one pod")
	errMissingInode    = errors.New("cgroup stat has no Linux inode")
)

type CgroupObserver struct {
	root    string
	watcher *fsnotify.Watcher
	changes chan struct{}
	errors  chan error
	done    chan struct{}

	mu      sync.RWMutex
	groups  map[types.UID]dataplane.Workload
	started bool
	closed  bool
	lastErr error
}

var _ dataplane.WorkloadObserver = (*CgroupObserver)(nil)

func FindCgroupRoot(mount string) (string, error) {
	var matches []string
	for _, path := range []string{
		filepath.Join(mount, "kubepods.slice"),
		filepath.Join(mount, "kubelet.slice", "kubelet-kubepods.slice"),
		filepath.Join(mount, "kubepods"),
	} {
		info, err := os.Stat(path)
		if err == nil && info.IsDir() {
			matches = append(matches, path)
		}
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return "", fmt.Errorf("discover pod cgroup root: %w", err)
		}
	}
	if len(matches) == 1 {
		return matches[0], nil
	}
	if len(matches) > 1 {
		return "", fmt.Errorf("%w: %v under %s", errAmbiguousRoot, matches, mount)
	}
	return "", fmt.Errorf("%w under %s", errMissingRoot, mount)
}

func NewCgroupObserver(root string) (*CgroupObserver, error) {
	if strconv.IntSize != 64 {
		return nil, errPlatform
	}
	if !filepath.IsAbs(root) {
		return nil, errRelativeRoot
	}
	var stat unix.Statfs_t
	if err := unix.Statfs(root, &stat); err != nil {
		return nil, fmt.Errorf("inspect pod cgroup filesystem: %w", err)
	}
	if stat.Type != unix.CGROUP2_SUPER_MAGIC {
		return nil, errCgroupVersion
	}
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return nil, fmt.Errorf("watch pod cgroups: %w", err)
	}
	return &CgroupObserver{
		root: filepath.Clean(root), watcher: watcher,
		changes: make(chan struct{}, 1), errors: make(chan error, 1),
		done: make(chan struct{}),
	}, nil
}

func (o *CgroupObserver) Start(ctx context.Context) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.started || o.closed {
		return errObserverStarted
	}
	groups, err := o.scan()
	if err != nil {
		return err
	}
	o.groups, o.started = groups, true
	go o.watch(ctx)
	return nil
}

func (o *CgroupObserver) Changes() <-chan struct{} { return o.changes }

func (o *CgroupObserver) Errors() <-chan error { return o.errors }

func (o *CgroupObserver) Snapshot() (map[types.UID]dataplane.Workload, error) {
	o.mu.RLock()
	defer o.mu.RUnlock()
	if !o.started || o.closed {
		return nil, errObserverOffline
	}
	if o.lastErr != nil {
		return nil, o.lastErr
	}
	return maps.Clone(o.groups), nil
}

func (o *CgroupObserver) Close() error {
	o.mu.Lock()
	o.closed = true
	started := o.started
	o.mu.Unlock()
	err := o.watcher.Close()
	if started {
		<-o.done
	}
	if err != nil {
		return fmt.Errorf("close cgroup watcher: %w", err)
	}
	return nil
}

func (o *CgroupObserver) scan() (map[types.UID]dataplane.Workload, error) {
	groups := make(map[types.UID]dataplane.Workload)
	err := filepath.WalkDir(o.root, func(path string, entry fs.DirEntry, err error) error {
		if path != o.root && errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if !entry.IsDir() {
			return nil
		}
		uid, pod := directoryUID(entry.Name())
		if !pod {
			return o.watcher.Add(path)
		}
		group, err := directoryWorkload(path)
		if errors.Is(err, fs.ErrNotExist) {
			return filepath.SkipDir
		}
		if err != nil {
			return err
		}
		if _, exists := groups[uid]; exists {
			return fmt.Errorf("%w: %s", errDuplicateOwner, uid)
		}
		groups[uid] = group
		// The inherited root guard covers container descendants; only pod parents need filesystem watches.
		return filepath.SkipDir
	})
	if err != nil {
		return nil, fmt.Errorf("scan pod cgroups: %w", err)
	}
	return groups, nil
}

func directoryUID(name string) (types.UID, bool) {
	match := podDirectory.FindStringSubmatch(name)
	if len(match) != 2 {
		return "", false
	}
	return types.UID(strings.ReplaceAll(match[1], "_", "-")), true
}

func directoryWorkload(path string) (dataplane.Workload, error) {
	info, err := os.Stat(path)
	if err != nil {
		return dataplane.Workload{}, fmt.Errorf("stat pod cgroup: %w", err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return dataplane.Workload{}, fmt.Errorf("%w: %s", errMissingInode, path)
	}
	return dataplane.Workload{CgroupID: stat.Ino, CgroupPath: path}, nil
}

func (o *CgroupObserver) watch(ctx context.Context) {
	defer close(o.done)
	for {
		select {
		case <-ctx.Done():
			return
		case err, open := <-o.watcher.Errors:
			if !open {
				return
			}
			o.report(fmt.Errorf("cgroup watch failed: %w", err))
			return
		case event, open := <-o.watcher.Events:
			if !open {
				return
			}
			if event.Op&(fsnotify.Create|fsnotify.Remove|fsnotify.Rename) != 0 {
				if err := o.refresh(); err != nil {
					o.report(err)
					return
				}
			}
		}
	}
}

func (o *CgroupObserver) refresh() error {
	groups, err := o.scan()
	if err != nil {
		return fmt.Errorf("refresh pod cgroups: %w", err)
	}
	o.mu.Lock()
	changed := !maps.Equal(o.groups, groups)
	o.groups = groups
	o.mu.Unlock()
	if changed {
		select {
		case o.changes <- struct{}{}:
		default:
		}
	}
	return nil
}

func (o *CgroupObserver) report(err error) {
	o.mu.Lock()
	o.lastErr = err
	o.mu.Unlock()
	select {
	case o.errors <- err:
	default:
	}
}

// APIOnlyObserver is used by dataplanes whose startup guard operates on
// Kubernetes PodCIDRs rather than cgroup membership.
type APIOnlyObserver struct{}

var _ dataplane.WorkloadObserver = APIOnlyObserver{}

func (APIOnlyObserver) Start(context.Context) error { return nil }
func (APIOnlyObserver) Changes() <-chan struct{}    { return nil }
func (APIOnlyObserver) Errors() <-chan error        { return nil }
func (APIOnlyObserver) Close() error                { return nil }
func (APIOnlyObserver) Snapshot() (map[types.UID]dataplane.Workload, error) {
	return nil, nil
}
