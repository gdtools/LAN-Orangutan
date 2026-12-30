package notify

import (
	"testing"
	"time"

	"github.com/291-Group/LAN-Orangutan/internal/types"
)

// logStore is a fakeStore that also captures device logs and online flags, so
// Finish can be tested without a data directory.
type logStore struct {
	*fakeStore
	logs   []types.DeviceLog
	online map[string]bool
}

func (l *logStore) AppendDeviceLogs(entries []types.DeviceLog) error {
	l.logs = append(l.logs, entries...)
	return nil
}

func (l *logStore) ApplyScanPresence(scanStart time.Time, cidrs []string) error {
	if l.online == nil {
		l.online = make(map[string]bool)
	}
	for ip, d := range l.GetDevices() {
		l.online[ip] = d.Online
	}
	return nil
}

func TestDetectLogsOnlineAndOffline(t *testing.T) {
	now := time.Now()
	start := now.Add(-30 * time.Second)
	seenBefore := now.Add(-5 * time.Minute)
	before := map[string]*types.Device{
		// Was offline before and is found now: comes online.
		"10.0.0.5": {IP: "10.0.0.5", MAC: "AA:BB:CC:DD:EE:01", LastSeen: now.Add(-2 * time.Hour)},
		// Was online before and is not found now: goes offline at once.
		"10.0.0.6": {IP: "10.0.0.6", MAC: "AA:BB:CC:DD:EE:02", LastSeen: seenBefore, Online: true},
	}
	after := map[string]*types.Device{
		"10.0.0.5": {IP: "10.0.0.5", MAC: "AA:BB:CC:DD:EE:01", LastSeen: now, Online: true},
		"10.0.0.6": {IP: "10.0.0.6", MAC: "AA:BB:CC:DD:EE:02", LastSeen: seenBefore, Online: true},
	}

	logs := DetectLogs(before, after, start, now, []string{"10.0.0.0/24"})
	if len(logs) != 2 {
		t.Fatalf("got %d log entries, want 2: %+v", len(logs), logs)
	}
	var online, offline *types.DeviceLog
	for i := range logs {
		switch logs[i].Event {
		case types.DeviceLogOnline:
			online = &logs[i]
		case types.DeviceLogOffline:
			offline = &logs[i]
		}
	}
	if online == nil || online.IP != "10.0.0.5" || !online.Time.Equal(now) {
		t.Errorf("online entry = %+v, want 10.0.0.5 at now", online)
	}
	if offline == nil || offline.IP != "10.0.0.6" || !offline.Time.Equal(now) {
		t.Errorf("offline entry = %+v, want 10.0.0.6 at scan end %v", offline, now)
	}
}

// A device that was already offline stays quiet once its offline entry exists;
// the store drops the repeated offline entry, and a device with no entry yet
// gets one stamped with its last sighting.
func TestDetectLogsAlreadyOfflineDevice(t *testing.T) {
	now := time.Now()
	start := now.Add(-30 * time.Second)
	seen := now.Add(-2 * time.Hour)
	dev := types.Device{IP: "10.0.0.6", MAC: "AA:BB:CC:DD:EE:02", LastSeen: seen}
	before := map[string]*types.Device{"10.0.0.6": &dev}
	after := map[string]*types.Device{"10.0.0.6": &dev}
	logs := DetectLogs(before, after, start, now, []string{"10.0.0.0/24"})
	if len(logs) != 1 || logs[0].Event != types.DeviceLogOffline || logs[0].IP != "10.0.0.6" {
		t.Fatalf("logs = %+v, want one offline entry filling in the offline device", logs)
	}
	if !logs[0].Time.Equal(seen) {
		t.Errorf("offline time = %v, want last sighting %v", logs[0].Time, seen)
	}
}

// A scan of another network must not mark devices outside it offline.
func TestDetectLogsOnlyOfflineInsideScannedNetwork(t *testing.T) {
	now := time.Now()
	start := now.Add(-30 * time.Second)
	dev := types.Device{IP: "10.0.1.6", MAC: "AA:BB:CC:DD:EE:02", LastSeen: now.Add(-5 * time.Minute), Online: true}
	before := map[string]*types.Device{"10.0.1.6": &dev}
	after := map[string]*types.Device{"10.0.1.6": &dev}
	if logs := DetectLogs(before, after, start, now, []string{"10.0.0.0/24"}); len(logs) != 0 {
		t.Errorf("logs = %+v, want none for a device outside the scanned network", logs)
	}
	if logs := DetectLogs(before, after, start, now, nil); len(logs) != 0 {
		t.Errorf("logs = %+v, want none when no network was scanned", logs)
	}
}

func TestDetectLogsNewDeviceComesOnline(t *testing.T) {
	now := time.Now()
	start := now.Add(-30 * time.Second)
	after := map[string]*types.Device{
		"10.0.0.9": {IP: "10.0.0.9", MAC: "AA:BB:CC:DD:EE:09", LastSeen: now, Online: true},
	}
	logs := DetectLogs(nil, after, start, now, []string{"10.0.0.0/24"})
	if len(logs) != 1 || logs[0].Event != types.DeviceLogOnline || logs[0].IP != "10.0.0.9" {
		t.Errorf("new device logs = %+v, want one online entry", logs)
	}
}

func TestFinishRecordsDeviceLogs(t *testing.T) {
	store := &logStore{fakeStore: newFakeStore()}
	store.setDevice(types.Device{IP: "10.0.0.5", MAC: "AA:BB:CC:DD:EE:01", LastSeen: time.Now().Add(-2 * time.Hour)})

	scan := fastNotifier().Begin(store)
	scan.SetNetworks([]string{"10.0.0.0/24"})
	store.setDevice(types.Device{IP: "10.0.0.5", MAC: "AA:BB:CC:DD:EE:01", LastSeen: time.Now(), Online: true})
	scan.Finish()

	if len(store.logs) != 1 || store.logs[0].Event != types.DeviceLogOnline || store.logs[0].IP != "10.0.0.5" {
		t.Errorf("logs = %+v, want one online entry for 10.0.0.5", store.logs)
	}
}

func TestFinishRecordsOfflineImmediately(t *testing.T) {
	store := &logStore{fakeStore: newFakeStore()}
	dev := types.Device{IP: "10.0.0.6", MAC: "AA:BB:CC:DD:EE:02", LastSeen: time.Now().Add(-5 * time.Minute), Online: true}
	store.setDevice(dev)

	scan := fastNotifier().Begin(store)
	scan.SetNetworks([]string{"10.0.0.0/24"})
	before := time.Now()
	scan.Finish()

	if len(store.logs) != 1 || store.logs[0].Event != types.DeviceLogOffline || store.logs[0].IP != "10.0.0.6" {
		t.Fatalf("logs = %+v, want one offline entry for the device the scan missed", store.logs)
	}
	if store.logs[0].Time.Before(before) {
		t.Errorf("offline time = %v, want the scan time (not before %v)", store.logs[0].Time, before)
	}
}
