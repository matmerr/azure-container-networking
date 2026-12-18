//go:build linux

package datapath

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang-18 -target bpfel -tags linux -no-strip -go-package datapath datapath bpf/datapath.c -- -O2 -g -Wall -Werror -I/usr/include/x86_64-linux-gnu
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang-18 -target bpfel -tags linux -no-strip -go-package datapath cgroupcheck bpf/cgroupcheck.c -- -O2 -g -Wall -Werror -I/usr/include/x86_64-linux-gnu
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang-18 -target bpfel -tags linux -no-strip -go-package datapath netfiltercheck bpf/netfiltercheck.c -- -O2 -g -Wall -Werror -I/usr/include/x86_64-linux-gnu
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang-18 -target bpfel -tags linux -no-strip -go-package datapath policytest bpf/policytest.c -- -O2 -g -Wall -Werror -Wno-unused-function -I/usr/include/x86_64-linux-gnu
