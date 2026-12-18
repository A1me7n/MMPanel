//go:build !linux

package monitor

import "errors"

func (*Sampler) Sample() (Sample, error) {
	return Sample{}, errors.ErrUnsupported
}
