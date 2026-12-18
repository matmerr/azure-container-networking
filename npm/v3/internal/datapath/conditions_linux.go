//go:build linux

package datapath

import (
	"fmt"
	"slices"
	"strings"

	"github.com/Azure/azure-container-networking/npm/v3/internal/dataplane"
	"github.com/Azure/azure-container-networking/npm/v3/internal/policy"
	"k8s.io/apimachinery/pkg/types"
)

func classRuleLimitExceeded(class policy.Class) bool {
	return len(class.Ingress) > maxRulesPerDirection || len(class.Egress) > maxRulesPerDirection
}

type conditionScope struct {
	pods   int
	sample string
}

func classLimitConditions(snapshot *policy.Snapshot, local map[types.UID]uint64) []dataplane.Condition {
	affected := make(map[uint32]conditionScope)
	for uid := range local {
		pod := snapshot.Pods[uid]
		id := pod.ClassID
		if classRuleLimitExceeded(snapshot.Classes[id]) {
			scope := affected[id]
			scope.pods++
			sample := samplePod(pod)
			if scope.sample == "" || sample < scope.sample {
				scope.sample = sample
			}
			affected[id] = scope
		}
	}
	if len(affected) == 0 {
		return nil
	}
	ids := make([]uint32, 0, len(affected))
	for id := range affected {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	conditions := make([]dataplane.Condition, 0, len(ids))
	for _, id := range ids {
		conditions = append(conditions, dataplane.Condition{
			Reason:       "RuleLimitExceeded",
			Message:      classLimitMessage(id, snapshot.Classes[id], affected[id]),
			AffectedPods: affected[id].pods,
		})
	}
	return conditions
}

func samplePod(pod policy.Pod) string {
	if pod.Namespace == "" || pod.Name == "" {
		return string(pod.UID)
	}
	return fmt.Sprintf("%s/%s (uid=%s)", pod.Namespace, pod.Name, pod.UID)
}

func classLimitMessage(id uint32, class policy.Class, scope conditionScope) string {
	var directions []string
	if len(class.Ingress) > maxRulesPerDirection {
		directions = append(directions, fmt.Sprintf("ingress=%d", len(class.Ingress)))
	}
	if len(class.Egress) > maxRulesPerDirection {
		directions = append(directions, fmt.Sprintf("egress=%d", len(class.Egress)))
	}
	return fmt.Sprintf("class=%d oversized[%s] cap=%d affectedPods=%d samplePod=%s; only oversized policy directions default-denied",
		id, strings.Join(directions, ", "), maxRulesPerDirection, scope.pods, scope.sample)
}

func (b *Backend) Conditions() []dataplane.Condition {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Clone(b.conditions)
}

func (a *Adapter) Conditions() []dataplane.Condition {
	a.mu.Lock()
	defer a.mu.Unlock()
	reporter, ok := a.backend.(dataplane.ConditionReporter)
	if !ok {
		return nil
	}
	return slices.Clone(reporter.Conditions())
}
