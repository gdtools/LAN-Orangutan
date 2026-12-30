package storage

import (
	"testing"
	"time"

	"github.com/291-Group/LAN-Orangutan/internal/types"
)

func TestApplyScanPresenceMarksMissedDevicesOffline(t *testing.T) {
	s := newTestStorage(t)
	start := time.Now()
	// seen has a LastSeen stamped during the scan; missed was online before but
	// is not seen this time; other is on a network the scan did not cover.
	if err := s.MergeDevices([]types.Device{
		{IP: "192.168.1.10", MAC: "74:E9:BF:9E:FE:C0"},
		{IP: "192.168.1.11", MAC: "74:E9:BF:9E:FE:C1"},
		{IP: "10.0.2.10", MAC: "74:E9:BF:9E:FE:C2"},
	}); err != nil {
		t.Fatal(err)
	}
	// Simulate all three online from an earlier scan.
	for _, d := range s.GetDevices() {
		d.Online = true
		d.LastSeen = start.Add(-5 * time.Minute)
		if err := s.UpdateDevice(d); err != nil {
			t.Fatal(err)
		}
	}
	seen := s.GetDevice("192.168.1.10")
	seen.LastSeen = start.Add(10 * time.Second)
	if err := s.UpdateDevice(seen); err != nil {
		t.Fatal(err)
	}

	if err := s.ApplyScanPresence(start, []string{"192.168.1.0/24"}); err != nil {
		t.Fatal(err)
	}
	if d := s.GetDevice("192.168.1.10"); !d.IsOnline() {
		t.Error("device found by the scan should be online")
	}
	if d := s.GetDevice("192.168.1.11"); d.IsOnline() {
		t.Error("device missed by the scan should be offline immediately")
	}
	if d := s.GetDevice("10.0.2.10"); !d.IsOnline() {
		t.Error("device outside the scanned network should keep its state")
	}
}

func TestApplyScanPresenceWithoutScannedNetworkChangesNothing(t *testing.T) {
	s := newTestStorage(t)
	start := time.Now()
	if err := s.MergeDevices([]types.Device{{IP: "192.168.1.10", MAC: "74:E9:BF:9E:FE:C0"}}); err != nil {
		t.Fatal(err)
	}
	d := s.GetDevice("192.168.1.10")
	d.LastSeen = start.Add(-5 * time.Minute)
	d.Online = true
	if err := s.UpdateDevice(d); err != nil {
		t.Fatal(err)
	}
	if err := s.ApplyScanPresence(start, nil); err != nil {
		t.Fatal(err)
	}
	if !s.GetDevice("192.168.1.10").IsOnline() {
		t.Error("a failed scan with no networks must not mark devices offline")
	}
}
