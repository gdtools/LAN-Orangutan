package notify

import (
	"reflect"
	"testing"
	"time"

	"github.com/291-Group/LAN-Orangutan/internal/types"
	"github.com/291-Group/LAN-Orangutan/internal/uerr"
	"strings"
)

var t0 = time.Date(2026, 10, 20, 12, 0, 0, 0, time.UTC)

func devs(list ...types.Device) map[string]*types.Device {
	m := make(map[string]*types.Device, len(list))
	for i := range list {
		d := list[i]
		m[d.IP] = &d
	}
	return m
}

// eventsOf flattens changes to "event ip" strings for easy comparison.
func eventsOf(changes []Change) []string {
	out := []string{}
	for _, c := range changes {
		s := c.Event + " " + c.Device.IP
		if c.PreviousIP != "" {
			s += " from " + c.PreviousIP
		}
		out = append(out, s)
	}
	return out
}

func TestDetect(t *testing.T) {
	scanStart := t0
	scanEnd := t0.Add(30 * time.Second)
	online := scanStart.Add(-5 * time.Minute)
	offline := scanStart.Add(-3 * time.Hour)
	seenNow := scanEnd

	known := types.Device{IP: "10.0.0.1", MAC: "aa:aa:aa:aa:aa:01", LastSeen: online, Online: true}

	tests := []struct {
		name   string
		before map[string]*types.Device
		after  map[string]*types.Device
		want   []string
	}{
		{
			name:   "first scan of an empty inventory is a baseline",
			before: devs(),
			after:  devs(types.Device{IP: "10.0.0.5", LastSeen: seenNow}),
			want:   []string{},
		},
		{
			name:   "brand new device is new and unexpected",
			before: devs(known),
			after:  devs(known, types.Device{IP: "10.0.0.5", MAC: "bb:bb:bb:bb:bb:05", LastSeen: seenNow}),
			want:   []string{"device.new 10.0.0.5", "device.unexpected 10.0.0.5"},
		},
		{
			name:   "unexpected device still online fires nothing",
			before: devs(known),
			after:  devs(types.Device{IP: "10.0.0.1", MAC: known.MAC, LastSeen: seenNow}),
			want:   []string{},
		},
		{
			name:   "unexpected device back after being offline",
			before: devs(types.Device{IP: "10.0.0.1", MAC: known.MAC, LastSeen: offline}),
			after:  devs(types.Device{IP: "10.0.0.1", MAC: known.MAC, LastSeen: seenNow}),
			want:   []string{"device.unexpected 10.0.0.1"},
		},
		{
			name:   "expected device back after being offline is not unexpected",
			before: devs(types.Device{IP: "10.0.0.1", MAC: known.MAC, Expected: true, LastSeen: offline}),
			after:  devs(types.Device{IP: "10.0.0.1", MAC: known.MAC, Expected: true, LastSeen: seenNow}),
			want:   []string{},
		},
		{
			name:   "offline device not seen by this scan fires nothing",
			before: devs(types.Device{IP: "10.0.0.1", MAC: known.MAC, LastSeen: offline}),
			after:  devs(types.Device{IP: "10.0.0.1", MAC: known.MAC, LastSeen: offline}),
			want:   []string{},
		},
		{
			name:   "online device that moved is moved only",
			before: devs(types.Device{IP: "10.0.0.1", MAC: known.MAC, Expected: true, LastSeen: online}),
			after: devs(types.Device{IP: "10.0.0.9", MAC: known.MAC, Expected: true, LastSeen: seenNow,
				AddressHistory: []types.AddressChange{{IP: "10.0.0.1", ChangedAt: scanEnd}}}),
			want: []string{"device.moved 10.0.0.9 from 10.0.0.1"},
		},
		{
			name:   "unexpected device that was offline and comes back at a new IP",
			before: devs(types.Device{IP: "10.0.0.1", MAC: known.MAC, LastSeen: offline}),
			after: devs(types.Device{IP: "10.0.0.9", MAC: known.MAC, LastSeen: seenNow,
				AddressHistory: []types.AddressChange{{IP: "10.0.0.1", ChangedAt: scanEnd}}}),
			want: []string{"device.moved 10.0.0.9 from 10.0.0.1", "device.unexpected 10.0.0.9"},
		},
		{
			name: "old address history is not a new move",
			before: devs(types.Device{IP: "10.0.0.9", MAC: known.MAC, Expected: true, LastSeen: online,
				AddressHistory: []types.AddressChange{{IP: "10.0.0.1", ChangedAt: offline}}}),
			after: devs(types.Device{IP: "10.0.0.9", MAC: known.MAC, Expected: true, LastSeen: seenNow,
				AddressHistory: []types.AddressChange{{IP: "10.0.0.1", ChangedAt: offline}}}),
			want: []string{},
		},
		{
			name:   "device without a MAC at a new IP is new",
			before: devs(types.Device{IP: "10.0.0.1", LastSeen: online, Online: true}),
			after:  devs(types.Device{IP: "10.0.0.1", LastSeen: seenNow}, types.Device{IP: "10.0.0.2", LastSeen: seenNow}),
			want:   []string{"device.new 10.0.0.2", "device.unexpected 10.0.0.2"},
		},
		{
			name:   "IPv6 privacy address is not reported",
			before: devs(known),
			after:  devs(known, types.Device{IP: "2001:db8::1234", MAC: "f6:c0:74:52:09:ae", LastSeen: seenNow}),
			want:   []string{},
		},
		{
			name:   "IPv6 device with a hardware MAC is reported",
			before: devs(known),
			after:  devs(known, types.Device{IP: "2001:db8::10", MAC: "dc:a6:32:e8:95:09", LastSeen: seenNow}),
			want:   []string{"device.new 2001:db8::10", "device.unexpected 2001:db8::10"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := eventsOf(Detect(tt.before, tt.after, scanStart, scanEnd))
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

// Running the same comparison again after a scan has already been reported
// must find nothing: each event is one transition, not a state.
func TestDetectNoRepeatOnNextScan(t *testing.T) {
	before := devs(types.Device{IP: "10.0.0.1", MAC: "aa:aa:aa:aa:aa:01", LastSeen: t0.Add(-5 * time.Minute), Online: true})
	after1 := devs(
		types.Device{IP: "10.0.0.1", MAC: "aa:aa:aa:aa:aa:01", LastSeen: t0, Online: true},
		types.Device{IP: "10.0.0.5", MAC: "bb:bb:bb:bb:bb:05", LastSeen: t0, Online: true},
	)
	if got := Detect(before, after1, t0.Add(-time.Second), t0); len(got) != 2 {
		t.Fatalf("first scan: want new+unexpected, got %v", eventsOf(got))
	}
	next := t0.Add(5 * time.Minute)
	after2 := devs(
		types.Device{IP: "10.0.0.1", MAC: "aa:aa:aa:aa:aa:01", LastSeen: next},
		types.Device{IP: "10.0.0.5", MAC: "bb:bb:bb:bb:bb:05", LastSeen: next},
	)
	if got := Detect(after1, after2, next.Add(-time.Second), next); len(got) != 0 {
		t.Fatalf("second scan should be quiet, got %v", eventsOf(got))
	}
}

func TestDetectMissing(t *testing.T) {
	scanStart := t0
	scanEnd := t0.Add(30 * time.Second)
	onlineBefore := types.Device{IP: "10.0.0.1", Expected: true, LastSeen: t0.Add(-5 * time.Minute), Online: true}
	tests := []struct {
		name          string
		before, after map[string]*types.Device
		want          []string
	}{
		{
			name:   "expected device online before and not found now",
			before: devs(onlineBefore),
			after:  devs(onlineBefore),
			want:   []string{"device.missing 10.0.0.1"},
		},
		{
			name:   "expected device still found now",
			before: devs(onlineBefore),
			after:  devs(types.Device{IP: "10.0.0.1", Expected: true, LastSeen: scanEnd, Online: true}),
			want:   []string{},
		},
		{
			name:   "expected device already offline before",
			before: devs(types.Device{IP: "10.0.0.1", Expected: true, LastSeen: t0.Add(-time.Hour)}),
			after:  devs(types.Device{IP: "10.0.0.1", Expected: true, LastSeen: t0.Add(-time.Hour)}),
			want:   []string{},
		},
		{
			name:   "not expected",
			before: devs(types.Device{IP: "10.0.0.1", LastSeen: t0.Add(-5 * time.Minute), Online: true}),
			after:  devs(types.Device{IP: "10.0.0.1", LastSeen: t0.Add(-5 * time.Minute), Online: true}),
			want:   []string{},
		},
		{
			name:   "first scan of an empty inventory is a baseline",
			before: devs(),
			after:  devs(types.Device{IP: "10.0.0.1", Expected: true, LastSeen: scanEnd, Online: true}),
			want:   []string{},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := eventsOf(DetectMissing(tt.before, tt.after, scanStart, scanEnd))
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

// Missing fires once per disappearance: after the scan that missed it the
// device is offline, so the next scan sees it was already offline.
func TestDetectMissingFiresOncePerDisappearance(t *testing.T) {
	dev := types.Device{IP: "10.0.0.1", Expected: true, LastSeen: t0.Add(-5 * time.Minute), Online: true}
	before := devs(dev)
	after := devs(dev)
	start := t0
	fired := 0
	for i := 0; i < 5; i++ {
		changes := DetectMissing(before, after, start, start.Add(30*time.Second))
		fired += len(changes)
		// Storage clears Online when a scan misses the device.
		for _, d := range after {
			d.Online = false
		}
		before = devs(types.Device{IP: dev.IP, Expected: true, LastSeen: dev.LastSeen})
		start = start.Add(5 * time.Minute)
	}
	if fired != 1 {
		t.Fatalf("missing fired %d times over 5 scans, want 1", fired)
	}
}

func TestDedupeSuppressesRepeats(t *testing.T) {
	n := New()
	c := Change{Event: EventNew, Device: types.Device{IP: "10.0.0.5", MAC: "bb:bb:bb:bb:bb:05"}}
	if got := n.dedupe([]Change{c}, t0); len(got) != 1 {
		t.Fatalf("first report should pass, got %d", len(got))
	}
	if got := n.dedupe([]Change{c}, t0.Add(time.Minute)); len(got) != 0 {
		t.Fatalf("an overlapping scan should not report it again, got %d", len(got))
	}
	if got := n.dedupe([]Change{c}, t0.Add(2*time.Hour)); len(got) != 1 {
		t.Fatalf("after the window it may fire again, got %d", len(got))
	}
}

func TestNormalizeEvents(t *testing.T) {
	got, err := NormalizeEvents([]string{"moved", " NEW ", "device.new", "missing"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{EventNew, EventMissing, EventMoved}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	_, err = NormalizeEvents([]string{"new", "exploded"})
	if err == nil {
		t.Fatal("an unknown event should be rejected")
	}
	// The message names both spellings, since both are accepted, and the code
	// carries what was typed.
	if !strings.Contains(err.Error(), "new") || !strings.Contains(err.Error(), "device.new") {
		t.Errorf("error should mention the short and full forms: %v", err)
	}
	if e, ok := uerr.Of(err); !ok || e.Code != "event.unknown" || e.Args["event"] != "exploded" {
		t.Errorf("unknown event should carry event.unknown and the typed name: %v", err)
	}
	_, err = NormalizeEvents([]string{"", " "})
	if e, ok := uerr.Of(err); !ok || e.Code != "event.none" {
		t.Errorf("no events should be rejected with event.none: %v", err)
	}
}

func TestForWebhookCollapsesNewAndUnexpected(t *testing.T) {
	d := types.Device{IP: "10.0.0.5"}
	changes := []Change{
		{Event: EventNew, Device: d},
		{Event: EventUnexpected, Device: d},
		{Event: EventUnexpected, Device: types.Device{IP: "10.0.0.6"}},
	}
	both := types.Webhook{Events: []string{EventNew, EventUnexpected}}
	if got := eventsOf(forWebhook(both, changes)); !reflect.DeepEqual(got, []string{"device.new 10.0.0.5", "device.unexpected 10.0.0.6"}) {
		t.Errorf("both: got %v", got)
	}
	onlyUnexpected := types.Webhook{Events: []string{EventUnexpected}}
	if got := forWebhook(onlyUnexpected, changes); len(got) != 2 {
		t.Errorf("unexpected only: got %v", eventsOf(got))
	}
	var many []Change
	for i := 0; i < 50; i++ {
		many = append(many, Change{Event: EventMissing, Device: types.Device{IP: "10.0.1." + string(rune('a'+i))}})
	}
	if got := forWebhook(types.Webhook{Events: []string{EventMissing}}, many); len(got) != maxPerScan {
		t.Errorf("cap: got %d, want %d", len(got), maxPerScan)
	}
}

// Issue #67: storage now keeps a device's identity by MAC when addresses
// change hands, and the events have to read that the same way.
func TestDetectAddressesChangingHands(t *testing.T) {
	scanStart := t0
	scanEnd := t0.Add(30 * time.Second)
	online := scanStart.Add(-5 * time.Minute)
	moved := func(from string) []types.AddressChange {
		return []types.AddressChange{{IP: from, ChangedAt: scanEnd}}
	}

	t.Run("two devices swap addresses", func(t *testing.T) {
		before := devs(
			types.Device{IP: "10.0.0.10", MAC: "08:00:00:00:00:01", Label: "TV", Expected: true, LastSeen: online, Online: true},
			types.Device{IP: "10.0.0.20", MAC: "08:00:00:00:00:02", Label: "Printer", Expected: true, LastSeen: online, Online: true},
		)
		after := devs(
			types.Device{IP: "10.0.0.10", MAC: "08:00:00:00:00:02", Label: "Printer", Expected: true, LastSeen: scanEnd, AddressHistory: moved("10.0.0.20")},
			types.Device{IP: "10.0.0.20", MAC: "08:00:00:00:00:01", Label: "TV", Expected: true, LastSeen: scanEnd, AddressHistory: moved("10.0.0.10")},
		)
		got := eventsOf(Detect(before, after, scanStart, scanEnd))
		want := []string{"device.moved 10.0.0.10 from 10.0.0.20", "device.moved 10.0.0.20 from 10.0.0.10"}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("got %v, want %v", got, want)
		}
	})

	t.Run("a labelled device comes back after its address was taken", func(t *testing.T) {
		before := devs(
			types.Device{IP: "10.0.0.20", MAC: "08:00:00:00:00:04", LastSeen: online, Online: true},
		)
		after := devs(
			types.Device{IP: "10.0.0.20", MAC: "08:00:00:00:00:04", LastSeen: scanEnd},
			types.Device{IP: "10.0.0.40", MAC: "08:00:00:00:00:03", Label: "Old laptop", Expected: true, LastSeen: scanEnd, AddressHistory: moved("10.0.0.20")},
		)
		got := eventsOf(Detect(before, after, scanStart, scanEnd))
		want := []string{"device.moved 10.0.0.40 from 10.0.0.20"}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("got %v, want %v", got, want)
		}
	})

	t.Run("a different device at a known address is new", func(t *testing.T) {
		before := devs(
			types.Device{IP: "10.0.0.10", MAC: "08:00:00:00:00:01", Label: "TV", Expected: true, LastSeen: online, Online: true},
		)
		after := devs(
			types.Device{IP: "10.0.0.10", MAC: "08:00:00:00:00:09", LastSeen: scanEnd},
		)
		got := eventsOf(Detect(before, after, scanStart, scanEnd))
		want := []string{"device.new 10.0.0.10", "device.unexpected 10.0.0.10"}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("got %v, want %v", got, want)
		}
	})
}
