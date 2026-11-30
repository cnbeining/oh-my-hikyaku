//go:build !unix

package main

func installReload(reload func()) {}
