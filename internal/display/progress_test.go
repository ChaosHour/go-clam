package display

import (
	"strings"
	"testing"
	"time"
)

func TestSummaryLine(t *testing.T) {
	done := summaryLine(10, 2*time.Second, false)
	if !strings.Contains(done, "Scan complete") || !strings.Contains(done, "Scanned 10 files") {
		t.Errorf("complete summary wrong: %q", done)
	}
	if strings.Contains(done, "interrupted") {
		t.Errorf("complete summary mentions interruption: %q", done)
	}

	partial := summaryLine(4, 2*time.Second, true)
	if !strings.Contains(partial, "Scan interrupted") || !strings.Contains(partial, "incomplete") {
		t.Errorf("interrupted summary wrong: %q", partial)
	}
	if strings.Contains(partial, "Scan complete") {
		t.Errorf("interrupted summary claims completion: %q", partial)
	}
}
