//go:build !darwin && !linux

package proxy

import "errors"

func renameIdentityNoReplace(_, _ string) error {
	return errors.ErrUnsupported
}
