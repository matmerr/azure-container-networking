//go:build linux

package datapath

// Discovery can race cgroup deletion/reuse; filesystem failures remain errors.
type cgroupIdentityReader interface {
	ID(string) (uint64, error)
}

func (a *Adapter) RetryRequired() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.retryRequired
}

func (a *Adapter) workloadCgroupID(path string) (uint64, error) {
	if a.cgroups != nil {
		id, err := a.cgroups.ID(path)
		return id, wrapError("read workload cgroup identity", err)
	}
	return CgroupID(path)
}
