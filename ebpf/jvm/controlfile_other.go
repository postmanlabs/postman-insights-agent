//go:build !linux

package jvm

import "errors"

var errNoControlDir = errors.New("no control directory")

func writeControl(*Process, []byte, bool) error {
	return errors.New("jvm: control files are only supported on Linux")
}

func platformOps(string) (attachOps, error) { return nil, errAttachUnsupported }

// missingSetIDCaps is the Linux capability check; attach is unsupported here.
var missingSetIDCaps = func() []string { return nil }
