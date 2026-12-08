//go:build linux

package main

import (
	"errors"
	"sync/atomic"

	"github.com/vishvananda/netlink/nl"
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
	socket, err := nl.Subscribe(unix.NETLINK_NETFILTER, unix.NFNLGRP_NFTABLES)
	if err != nil {
		return nil, nil, err
	}
	var count atomic.Uint64
	var up atomic.Bool
	up.Store(true)
	go func() {
		defer socket.Close()
		countFirewallChanges(func() error { _, _, err := socket.Receive(); return err }, &count, &up)
	}()
	return func() (uint64, bool) { return count.Load(), up.Load() }, socket.Close, nil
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
