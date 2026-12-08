//go:build linux

package main

import (
	"errors"
	"os"
	"sync/atomic"

	"github.com/xtls/xray-core/common/log"
	"golang.org/x/sys/unix"
)

// watchFirewallChanges subscribes to the kernel's nftables notifications. The returned function is
// firewallKeeper.changes. The subscription lives as long as the process: the worker ends with its tunnel.
func watchFirewallChanges() func() (uint64, bool) {
	changes, _, err := startFirewallWatch()
	if err != nil {
		log.Record(&log.GeneralMessage{Severity: log.Severity_Warning,
			Content: "Could not watch nftables changes; checking the VPN firewall every second instead: " + err.Error()})
		return func() (uint64, bool) { return 0, false }
	}
	return changes
}

func startFirewallWatch() (func() (uint64, bool), func(), error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_NETFILTER)
	if err != nil {
		return nil, nil, err
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{
		Family: unix.AF_NETLINK,
		Groups: 1 << (unix.NFNLGRP_NFTABLES - 1),
	}); err != nil {
		_ = unix.Close(fd)
		return nil, nil, err
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		return nil, nil, err
	}
	file := os.NewFile(uintptr(fd), "nftables")
	var count atomic.Uint64
	var up atomic.Bool
	up.Store(true)
	go func() {
		defer file.Close()
		buffer := make([]byte, 64<<10)
		countFirewallChanges(func() error { _, err := file.Read(buffer); return err }, &count, &up)
	}()
	return func() (uint64, bool) { return count.Load(), up.Load() }, func() { _ = file.Close() }, nil
}

func countFirewallChanges(receive func() error, count *atomic.Uint64, up *atomic.Bool) {
	for {
		switch err := receive(); {
		case err == nil, errors.Is(err, unix.ENOBUFS):
			count.Add(1)
		case errors.Is(err, unix.EINTR):
		default:
			up.Store(false)
			return
		}
	}
}
