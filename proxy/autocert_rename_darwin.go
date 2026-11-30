package proxy

import "golang.org/x/sys/unix"

func renameIdentityNoReplace(from, to string) error {
	return unix.RenamexNp(from, to, unix.RENAME_EXCL)
}
