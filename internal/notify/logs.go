package notify

import (
	"net"
	"sort"
	"strings"
	"time"

	"github.com/291-Group/LAN-Orangutan/internal/types"
)

// DetectLogs returns the online/offline transitions to record in the device
// log. It compares the device list from before a scan (at beforeAt) with the
// list after it (at afterAt), the same way Detect does for webhooks.
//
// A device found by this scan is online; an online entry is recorded when it
// was not online before the scan (including the first time a device is
// discovered). A device that was online before the scan and was not found by
// it goes offline at once: an offline entry stamped at afterAt is recorded,
// and the device's online flag is cleared by storage. Only devices inside one
// of cidrs can go offline, so a scan of one network does not affect another;
// an empty cidrs records no offline transitions. A device that was already
// offline stays offline, and is stamped with its last sighting only when it
// has no offline entry yet so older installs fill in their log once.
func DetectLogs(before, after map[string]*types.Device, beforeAt, afterAt time.Time, cidrs []string) []types.DeviceLog {
	nets := make([]*net.IPNet, 0, len(cidrs))
	for _, c := range cidrs {
		if _, n, err := net.ParseCIDR(c); err == nil {
			nets = append(nets, n)
		}
	}

	ips := make([]string, 0, len(after))
	for ip := range after {
		ips = append(ips, ip)
	}
	sort.Strings(ips)

	var logs []types.DeviceLog
	for _, ip := range ips {
		cur := after[ip]
		if ephemeral(cur) {
			continue
		}
		prior := before[ip]
		// A different MAC at a known address is a different device.
		if prior != nil && cur.MAC != "" && prior.MAC != "" && !strings.EqualFold(prior.MAC, cur.MAC) {
			prior = nil
		}
		if prior == nil {
			if old := movedFrom(cur, before, beforeAt); old != "" {
				if p := before[old]; p != nil && strings.EqualFold(p.MAC, cur.MAC) {
					prior = p
				}
			}
		}

		seen := seenInScan(cur, beforeAt)
		priorOnline := prior != nil && prior.Online

		if seen && !priorOnline {
			logs = append(logs, types.DeviceLog{
				IP:    cur.IP,
				MAC:   cur.MAC,
				Event: types.DeviceLogOnline,
				Time:  afterAt,
			})
		}

		if !seen && inCIDRs(ip, nets) {
			if priorOnline {
				logs = append(logs, types.DeviceLog{
					IP:    cur.IP,
					MAC:   cur.MAC,
					Event: types.DeviceLogOffline,
					Time:  afterAt,
				})
			} else if prior != nil && !prior.LastSeen.IsZero() {
				logs = append(logs, types.DeviceLog{
					IP:    cur.IP,
					MAC:   cur.MAC,
					Event: types.DeviceLogOffline,
					Time:  prior.LastSeen,
				})
			}
		}
	}
	return logs
}

// inCIDRs reports whether ip belongs to one of nets.
func inCIDRs(ip string, nets []*net.IPNet) bool {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	for _, n := range nets {
		if n.Contains(parsed) {
			return true
		}
	}
	return false
}
