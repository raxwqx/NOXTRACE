package main

import "testing"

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
