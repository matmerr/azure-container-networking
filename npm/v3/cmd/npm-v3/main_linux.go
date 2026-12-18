package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"

	networkpolicy "github.com/Azure/azure-container-networking/npm/v3"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
)

var (
	errUsage   = errors.New("usage: npm-v3 apply --policy FILE --pod FILE --ifindex N --pin PATH | detach --pin PATH")
	errCommand = errors.New("unknown command")
	errPin     = errors.New("--pin is required and positional arguments are not accepted")
	errApply   = errors.New("apply requires --policy, --pod, and a positive --ifindex")
)

type commandOptions struct {
	command, pin, policyFile, podFile string
	ifindex                           int
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "npm-v3: %+v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	options, err := parseCommand(args)
	if err != nil {
		return err
	}
	if options.command == "apply" {
		return applyCommand(options)
	}
	if err := networkpolicy.Detach(options.pin); err != nil {
		return fmt.Errorf("detach policy: %w", err)
	}
	fmt.Printf("Detached policy at %s\n", options.pin)
	return nil
}

func parseCommand(args []string) (commandOptions, error) {
	var options commandOptions
	if len(args) == 0 {
		return options, errUsage
	}
	options.command = args[0]
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	flags.StringVar(&options.pin, "pin", "", "dedicated TCX link pin path on bpffs")
	switch args[0] {
	case "apply":
		flags.StringVar(&options.policyFile, "policy", "", "one standard NetworkPolicy as JSON")
		flags.StringVar(&options.podFile, "pod", "", "selected Pod as JSON")
		flags.IntVar(&options.ifindex, "ifindex", 0, "host-side pod veth interface index")
	case "detach":
	default:
		return options, fmt.Errorf("%w %q", errCommand, args[0])
	}
	if err := flags.Parse(args[1:]); err != nil {
		return options, fmt.Errorf("parse command flags: %w", err)
	}
	if options.pin == "" || flags.NArg() != 0 {
		return options, errPin
	}
	return options, nil
}

func applyCommand(options commandOptions) error {
	if options.policyFile == "" || options.podFile == "" || options.ifindex <= 0 {
		return errApply
	}
	var policy networkingv1.NetworkPolicy
	if err := readJSON(options.policyFile, &policy); err != nil {
		return err
	}
	var pod corev1.Pod
	if err := readJSON(options.podFile, &pod); err != nil {
		return err
	}
	compiled, err := networkpolicy.Compile(&policy, &pod)
	if err != nil {
		return fmt.Errorf("compile policy: %w", err)
	}
	iface, err := net.InterfaceByIndex(options.ifindex)
	if err != nil {
		return fmt.Errorf("find host veth: %w", err)
	}
	if err := compiled.Apply(networkpolicy.ApplyOptions{
		InterfaceIndex: iface.Index,
		PinPath:        options.pin,
	}); err != nil {
		return fmt.Errorf("apply policy: %w", err)
	}
	fmt.Printf("Applied %s/%s to pod %s on host interface %s (%d); %d allow rules; link pinned at %s\n",
		policy.Namespace, policy.Name, pod.Name, iface.Name, iface.Index, compiled.RuleCount(), options.pin)
	return nil
}

func readJSON(path string, value any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	if err := json.Unmarshal(data, value); err != nil {
		return fmt.Errorf("decode %s: %w", path, err)
	}
	return nil
}
