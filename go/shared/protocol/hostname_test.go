package protocol

import "testing"

func TestControllerLabels(t *testing.T) {
	if !ValidControllerLabel("0123456789abcdef0123456789abcdef") {
		t.Fatal("legacy label")
	}
	if !ValidControllerLabel("k7m4x9p2") {
		t.Fatal("short label")
	}
	if ValidControllerLabel("k7m4x9p") || ValidControllerLabel("evil") || ValidControllerLabel("not-a-label") {
		t.Fatal("rejected labels were accepted")
	}
	if !ReservedLabel("tunnel") || ReservedLabel("k7m4x9p2") {
		t.Fatal("reserved set")
	}
}
