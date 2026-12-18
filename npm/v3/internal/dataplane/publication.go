package dataplane

import "time"

// PublicationMetrics separates userspace preparation from kernel I/O without coupling the controller to a backend.
type PublicationMetrics struct {
	Backend      string        `json:"backend"`
	Mode         string        `json:"mode"`
	Build        time.Duration `json:"buildNanos"`
	Seal         time.Duration `json:"sealNanos"`
	Readback     time.Duration `json:"readbackNanos"`
	Verify       time.Duration `json:"verifyNanos"`
	Diff         time.Duration `json:"diffNanos"`
	Encode       time.Duration `json:"encodeNanos"`
	Commit       time.Duration `json:"commitNanos"`
	Elements     int           `json:"elements"`
	Added        int           `json:"added"`
	Removed      int           `json:"removed"`
	EncodedBytes int           `json:"encodedBytes,omitempty"`
	Success      bool          `json:"success"`
}

type PublicationReporter interface {
	PublicationMetrics() PublicationMetrics
}
