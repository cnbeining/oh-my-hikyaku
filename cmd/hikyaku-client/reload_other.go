//go:build !unix

package main

import "github.com/SukkaW/hikyaku/client"

func installReload(args []string, initial ClientConfig, c *client.Client) {}
