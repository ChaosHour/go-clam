package display

import (
	"fmt"
	"sync"
	"time"

	"github.com/fatih/color"
	"github.com/schollz/progressbar/v3"
)

// Colors for console output
var (
	Red    = color.New(color.FgRed).SprintFunc()
	Green  = color.New(color.FgGreen).SprintFunc()
	Yellow = color.New(color.FgYellow).SprintFunc()
)

// ProgressTracker handles synchronized progress bar updates and output
type ProgressTracker struct {
	Bar         *progressbar.ProgressBar
	Total       int
	OutputMutex sync.Mutex
	Verbose     bool
	StartTime   time.Time
}

// NewProgressTracker creates a new progress tracker. Pass total = -1 when
// the file count is not known yet (streaming discovery); the bar renders
// as a spinner with a running count until SetTotal is called.
func NewProgressTracker(total int, verbose bool) *ProgressTracker {
	bar := progressbar.NewOptions(total,
		progressbar.OptionSetDescription("Scanning files"),
		progressbar.OptionShowCount(),
		progressbar.OptionSetTheme(progressbar.Theme{Saucer: "=", SaucerPadding: "-"}),
		// Remove OptionClearOnFinish() to control display manually
	)

	return &ProgressTracker{
		Bar:       bar,
		Total:     total,
		Verbose:   verbose,
		StartTime: time.Now(),
	}
}

// SetTotal records the real file count once discovery finishes mid-scan.
// The bar keeps rendering as a counter, but Finish needs the total to
// close out the bar state correctly.
func (pt *ProgressTracker) SetTotal(total int) {
	pt.OutputMutex.Lock()
	defer pt.OutputMutex.Unlock()

	pt.Total = total
	pt.Bar.ChangeMax(total)
}

// LogResult logs a scan result with proper synchronization
func (pt *ProgressTracker) LogResult(message string, isClean bool, isError bool) {
	pt.OutputMutex.Lock()
	defer pt.OutputMutex.Unlock()

	// Add a newline before output for cleaner display
	if pt.Verbose {
		fmt.Println()
	}

	// Print the result with appropriate color
	if isError {
		fmt.Println(Red("[!]"), message)
	} else if isClean {
		if pt.Verbose {
			fmt.Println(Green("[+]"), message)
		}
	} else {
		fmt.Println(Red("[-]"), message)
	}

	// Update the progress bar; progressbar handles its own render throttling
	pt.Bar.Add(1)
}

// Finish completes the progress tracking and shows final statistics. When
// interrupted is true the scan was cancelled and the summary says so, so a
// partial result is never presented as a complete one.
func (pt *ProgressTracker) Finish(filesScanned, clean, infected, errors int64, interrupted bool) {
	pt.OutputMutex.Lock()
	defer pt.OutputMutex.Unlock()

	// Ensure the bar shows 100% completion (skip when the total was never
	// learned, or the scan was cancelled and is not complete)
	if !interrupted && pt.Total > 0 && !pt.Bar.IsFinished() {
		pt.Bar.Set(pt.Total)
	}

	// Now finish and clear the bar. Finishing fills it to 100%, which would
	// misrepresent a cancelled scan, so an interrupted bar is only cleared.
	if !interrupted {
		pt.Bar.Finish()
	}

	// Clear the progress bar line and move to next line
	fmt.Print("\r\033[K\n")

	fmt.Println(summaryLine(filesScanned, time.Since(pt.StartTime), interrupted))
	fmt.Printf("    %s: %d   %s: %d   %s: %d\n",
		Green("Clean"), clean, Red("Infected"), infected, Yellow("Errors"), errors)

	fmt.Println() // Extra blank line for spacing
}

// LogInfo logs an informational message without advancing the progress bar
func (pt *ProgressTracker) LogInfo(message string) {
	pt.OutputMutex.Lock()
	defer pt.OutputMutex.Unlock()

	// Clear the current progress bar line and move to a new line
	fmt.Print("\r\033[K")
	fmt.Println(Yellow("[*]"), message)

	// Re-render the progress bar if it's not finished
	if !pt.Bar.IsFinished() {
		pt.Bar.RenderBlank()
	}
}

// LogVerbose logs a message only in verbose mode
func (pt *ProgressTracker) LogVerbose(message string) {
	if !pt.Verbose {
		return
	}
	pt.LogInfo(message)
}

// summaryLine renders the headline of the final summary.
func summaryLine(filesScanned int64, elapsed time.Duration, interrupted bool) string {
	rate := float64(filesScanned) / elapsed.Seconds()
	if interrupted {
		return fmt.Sprintf("%s Scan interrupted - results are incomplete. Scanned %d files in %s (%.2f files/sec)",
			Red("[!]"), filesScanned, elapsed, rate)
	}
	return fmt.Sprintf("%s Scan complete. Scanned %d files in %s (%.2f files/sec)",
		Green("[+]"), filesScanned, elapsed, rate)
}
