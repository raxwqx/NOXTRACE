package main

import (
	"reflect"
	"strings"
	"testing"
)

func TestParsePorts(t *testing.T) {
	ports, err := parsePorts("80,22,80,8000-8002")
	if err != nil {
		t.Fatal(err)
	}
	want := []int{22, 80, 8000, 8001, 8002}
	if len(ports) != len(want) {
		t.Fatalf("got %v, want %v", ports, want)
	}
	for i := range want {
		if ports[i] != want[i] {
			t.Fatalf("got %v, want %v", ports, want)
		}
	}
}

func TestParsePortsRejectsTooMany(t *testing.T) {
	if _, err := parsePorts("1-257"); err == nil {
		t.Fatal("expected large range to be rejected")
	}
}

func TestParsePortsRejectsBadPort(t *testing.T) {
	if _, err := parsePorts("0,80"); err == nil {
		t.Fatal("expected invalid port to be rejected")
	}
}

func TestParsePortsRejectsEmptyElement(t *testing.T) {
	if _, err := parsePorts("80,,443"); err == nil {
		t.Fatal("expected empty element to be rejected")
	}
}

func TestParsePortsRejectsReversedRange(t *testing.T) {
	if _, err := parsePorts("100-10"); err == nil {
		t.Fatal("expected reversed range to be rejected")
	}
}

func TestParsePortsRejectsNonNumeric(t *testing.T) {
	if _, err := parsePorts("abc"); err == nil {
		t.Fatal("expected non-numeric port to be rejected")
	}
}

func TestParsePortsRejectsOutOfRange(t *testing.T) {
	for _, spec := range []string{"0", "70000", "1,0"} {
		if _, err := parsePorts(spec); err == nil {
			t.Fatalf("expected out-of-range port to be rejected: %s", spec)
		}
	}
}

func TestParsePortsAcceptsSinglePort(t *testing.T) {
	ports, err := parsePorts("443")
	if err != nil {
		t.Fatal(err)
	}
	if len(ports) != 1 || ports[0] != 443 {
		t.Fatalf("got %v, want [443]", ports)
	}
}

func TestPrepareAddressesSortsAndDeduplicates(t *testing.T) {
	got, notes := prepareAddresses([]string{"10.0.0.10", "::1", "10.0.0.2", "10.0.0.10"})
	want := []string{"10.0.0.2", "10.0.0.10", "::1"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if len(notes) != 0 {
		t.Fatalf("unexpected notes for short address list: %v", notes)
	}
}

func TestPrepareAddressesNotesTruncation(t *testing.T) {
	got, notes := prepareAddresses([]string{
		"10.0.0.10", "10.0.0.9", "10.0.0.8", "10.0.0.7", "10.0.0.6", "10.0.0.5",
	})
	want := []string{"10.0.0.5", "10.0.0.6", "10.0.0.7", "10.0.0.8"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "6 addresses") || !strings.Contains(notes[0], "first 4") {
		t.Fatalf("expected truncation note, got %v", notes)
	}
}
