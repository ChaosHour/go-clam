// A wrapper for ClamAV

package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ChaosHour/go-clam/internal/clamd"
	"github.com/ChaosHour/go-clam/internal/display"
	"github.com/fatih/color"
)

// define the flags
var (
	dirs          multiStringFlag // Replace single dir with multiple dirs
	clamscanPath  = flag.String("clamscan", "clamscan", "Path to clamscan binary")
	freshclamPath = flag.String("freshclam", "freshclam", "Path to freshclam binary")
	verbose       = flag.Bool("v", false, "Enable verbose output")
	useClamd      = flag.Bool("clamd", false, "Use clamd socket instead of clamscan (faster)")
	clamdSocket   = flag.String("socket", "/var/run/clamav/clamd.sock", "Path to clamd socket")
	fdPass        = flag.Bool("fdpass", true, "In clamd mode, open files here and pass the descriptor to clamd, so clamd needs no access of its own (use -fdpass=false to send paths)")
	excludeExt    multiStringFlag // Add exclude extensions flag
	includeExt    multiStringFlag // Add include extensions flag
	maxFileSize   = flag.Int64("max-size", 100, "Maximum file size to scan in MB (0 for unlimited)")
	skipHidden    = flag.Bool("skip-hidden", false, "Skip hidden files and directories")
	concurrency   = flag.Int("concurrency", 0, "Number of concurrent scans (0 = auto)")
	fastMode      = flag.Bool("fast", false, "Skip the virus definition freshness check and update (-update still forces one)")
	forceUpdate   = flag.Bool("update", false, "Force a virus definition update even if definitions are fresh")
	noQuarantine  = flag.Bool("no-quarantine", false, "Report infected files without moving them to ~/infected")
	clamdTimeout  = flag.Duration("clamd-timeout", 5*time.Minute, "In clamd mode, give up on a file clamd has not answered for after this long (0 = no limit)")
)

// Define a custom flag type to handle multiple string values
type multiStringFlag []string

func (m *multiStringFlag) String() string {
	return strings.Join(*m, ", ")
}

func (m *multiStringFlag) Set(value string) error {
	*m = append(*m, value)
	return nil
}

// Register the custom flags
func init() {
	flag.Var(&dirs, "d", "Directory to scan (can be specified multiple times)")
	flag.Var(&excludeExt, "exclude", "File extensions to exclude (can be specified multiple times)")
	flag.Var(&includeExt, "include", "Only scan these file extensions (can be specified multiple times; files without an extension are then skipped)")
}

// define the colors
var (
	red    = color.New(color.FgRed).SprintFunc()
	yellow = color.New(color.FgYellow).SprintFunc()
	green  = color.New(color.FgGreen).SprintFunc()
)

// Add logging configuration
var (
	logger = log.New(os.Stdout, "", log.LstdFlags)
)

// ScanResult represents the outcome of scanning a file
type ScanResult struct {
	File      string
	IsClean   bool
	Signature string // detection name when infected
	Message   string
	Error     error
}

// infectedMessage names the signature alongside the path, so a reported
// detection can be checked against clamscan/clamdscan directly.
func infectedMessage(r ScanResult) string {
	msg := "File is infected: " + r.File
	if r.Signature != "" {
		msg += " (" + r.Signature + ")"
	}
	return msg
}

// define freshclam function and print the output to the console
func freshclamCommand(ctx context.Context) *exec.Cmd {
	return exec.CommandContext(ctx, *freshclamPath, "-v")
}

// controlTimeout bounds clamd control commands (PING, RELOAD), which
// answer immediately when the daemon is healthy.
const controlTimeout = 30 * time.Second

// clamavDBDirs are the common virus-definition locations across platforms
// and package managers.
var clamavDBDirs = []string{
	"/var/lib/clamav",
	"/usr/local/share/clamav",
	"/usr/local/var/lib/clamav",
	"/opt/homebrew/var/lib/clamav",
	"/opt/local/share/clamav",
}

// definitionsAge returns the age of the newest virus-definition file found
// in dirs, or an error when none exist.
func definitionsAge(dirs []string) (time.Duration, error) {
	var newest time.Time
	for _, dir := range dirs {
		for _, name := range []string{"daily.cld", "daily.cvd", "main.cld", "main.cvd"} {
			if info, err := os.Stat(filepath.Join(dir, name)); err == nil && info.ModTime().After(newest) {
				newest = info.ModTime()
			}
		}
	}
	if newest.IsZero() {
		return 0, fmt.Errorf("no virus definition files found")
	}
	return time.Since(newest), nil
}

// Get the users home directory
func getHomeDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("error getting home directory: %w", err)
	}
	return home, nil
}

// infectedDirPath returns the quarantine directory (~/infected), resolved
// once for the whole run. Discovery skips it even when -no-quarantine is set.
func infectedDirPath() (string, error) {
	home, err := getHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "infected"), nil
}

// ensureInfectedDir creates the quarantine directory as 0700, or tightens an
// existing one to 0700, so other users cannot read quarantined malware or
// the manifest.
func ensureInfectedDir(dir string) error {
	info, err := os.Stat(dir)
	if os.IsNotExist(err) {
		fmt.Println(yellow("[*]"), "Creating infected directory:", dir)
		if err := os.Mkdir(dir, 0700); err != nil {
			return fmt.Errorf("error creating infected directory: %w", err)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("error checking infected directory: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("%s exists but is not a directory", dir)
	}
	if info.Mode().Perm()&0077 != 0 {
		if err := os.Chmod(dir, 0700); err != nil {
			return fmt.Errorf("error restricting infected directory permissions: %w", err)
		}
		fmt.Println(yellow("[*]"), "Restricted infected directory permissions to 0700")
	}
	fmt.Println(green("[+]"), "Infected directory ready")
	return nil
}

// create a function to get how many cores are available on the system and set the number of threads to half of that number
func getThreads() int {
	if *concurrency > 0 {
		return *concurrency
	}

	cores := runtime.NumCPU() / 2
	if cores < 1 {
		cores = 1
	}
	fmt.Println("Number of CPU cores:", runtime.NumCPU())
	fmt.Println("Number of threads to use:", cores)
	fmt.Println()
	return cores
}

// manifestName is the quarantine log inside the quarantine directory. It
// is never used as a destination for a quarantined file.
const manifestName = "quarantine.log"

// quarantine moves an infected file into the quarantine directory, adding
// a numeric suffix instead of overwriting an existing entry and falling
// back to copy+delete when the rename crosses filesystems. The moved file
// is made read-only for its owner (0400) so it can no longer be executed,
// and a manifest line records where it came from.
//
// A non-empty dest means the file was moved; err can still be set when a
// step after the move (chmod, manifest) failed.
func quarantine(file, dir, signature string) (string, error) {
	base := filepath.Base(file)
	var dest string
	for i := 0; ; i++ {
		name := base + suffix(i)
		if name == manifestName {
			continue // never write a quarantined file over the manifest
		}
		dest = filepath.Join(dir, name)
		if _, err := os.Lstat(dest); os.IsNotExist(err) {
			break
		}
	}

	if err := moveFile(file, dest); err != nil {
		return "", err
	}

	var errs []string
	if err := os.Chmod(dest, 0400); err != nil {
		errs = append(errs, "making quarantined file read-only: "+err.Error())
	}
	if err := appendManifest(dir, file, dest, signature); err != nil {
		errs = append(errs, "writing quarantine manifest: "+err.Error())
	}
	if len(errs) > 0 {
		return dest, fmt.Errorf("quarantined to %s, but %s", dest, strings.Join(errs, "; "))
	}
	return dest, nil
}

// suffix returns the collision suffix for attempt i (none for 0).
func suffix(i int) string {
	if i == 0 {
		return ""
	}
	return fmt.Sprintf(".%d", i)
}

// appendManifest records one quarantine as a tab-separated line: time
// (RFC 3339), signature, original absolute path, quarantined path.
func appendManifest(dir, file, dest, signature string) error {
	orig, err := filepath.Abs(file)
	if err != nil {
		orig = file
	}
	f, err := os.OpenFile(filepath.Join(dir, manifestName), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0600)
	if err != nil {
		return err
	}
	line := strings.Join([]string{time.Now().Format(time.RFC3339), signature, orig, dest}, "\t") + "\n"
	if _, err := f.WriteString(line); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// moveFile renames file to dest, falling back to copy+delete when the
// rename crosses filesystems.
func moveFile(file, dest string) error {
	if err := os.Rename(file, dest); err == nil {
		return nil
	}

	in, err := os.Open(file)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0400)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(dest)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(dest)
		return err
	}
	if err := os.Remove(file); err != nil {
		return fmt.Errorf("copied to %s but failed to remove original: %w", dest, err)
	}
	return nil
}

// exitCode follows the clamscan convention so cron/CI can react: 1 when
// infections were found, 130 when the scan was interrupted (the result is
// incomplete, so it must not read as clean), 2 when errors occurred, and
// 0 only for a complete, clean scan. Infections win over an interruption
// because they are the more urgent signal.
func exitCode(infected, errors int64, interrupted bool) int {
	switch {
	case infected > 0:
		return 1
	case interrupted:
		return 130
	case errors > 0:
		return 2
	}
	return 0
}

// discoveryStats counts files that were seen but not queued for scanning,
// so coverage is visible instead of silent.
type discoveryStats struct {
	Unreadable int // walk errors / stat failures
	NonRegular int // FIFOs, sockets, devices, symlinks
	Empty      int // zero-byte files
	Hidden     int // skipped via -skip-hidden
	TooLarge   int // over -max-size
	Filtered   int // excluded by -include/-exclude
}

// Total returns how many files were skipped for any reason.
func (s discoveryStats) Total() int {
	return s.Unreadable + s.NonRegular + s.Empty + s.Hidden + s.TooLarge + s.Filtered
}

// String renders only the non-zero skip reasons.
func (s discoveryStats) String() string {
	var parts []string
	add := func(n int, label string) {
		if n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, label))
		}
	}
	add(s.Unreadable, "unreadable")
	add(s.NonRegular, "non-regular")
	add(s.Empty, "empty")
	add(s.Hidden, "hidden")
	add(s.TooLarge, "over max-size")
	add(s.Filtered, "extension-filtered")
	return strings.Join(parts, ", ")
}

// discoverFiles walks all directories and calls emit for every file that
// should be scanned, never descending into the quarantine directory. It
// uses WalkDir so directory entries come without a stat; files are only
// stat'ed after the cheap name-based filters pass. When emit returns false
// (scan cancelled), the walk stops early. Streaming through a callback
// lets clamd mode start scanning while discovery is still running.
func discoverFiles(dirs []string, infectedDir string, emit func(string) bool) (discoveryStats, error) {
	var stats discoveryStats
	maxSizeBytes := *maxFileSize * 1024 * 1024 // Convert MB to bytes

	// Pre-compile extension maps for faster lookups
	includeMap := make(map[string]bool, len(includeExt))
	for _, ext := range includeExt {
		includeMap[strings.ToLower(ext)] = true
		includeMap["."+strings.ToLower(ext)] = true
	}

	excludeMap := make(map[string]bool, len(excludeExt))
	for _, ext := range excludeExt {
		excludeMap[strings.ToLower(ext)] = true
		excludeMap["."+strings.ToLower(ext)] = true
	}

	for _, dir := range dirs {
		err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				stats.Unreadable++
				return nil // Skip files we can't access
			}

			// Skip directories (we'll scan their contents)
			if d.IsDir() {
				// Never scan the quarantine directory itself
				if abs, err := filepath.Abs(path); err == nil && abs == infectedDir {
					return filepath.SkipDir
				}
				// Skip hidden directories if requested
				if *skipHidden && strings.HasPrefix(filepath.Base(path), ".") {
					return filepath.SkipDir
				}
				return nil
			}

			// Cheap name-based filters first - no stat needed
			if *skipHidden && strings.HasPrefix(filepath.Base(path), ".") {
				stats.Hidden++
				return nil
			}
			ext := strings.ToLower(filepath.Ext(path))
			if len(includeMap) > 0 && !includeMap[ext] {
				stats.Filtered++
				return nil
			}
			if len(excludeMap) > 0 && excludeMap[ext] {
				stats.Filtered++
				return nil
			}

			// Only scan regular files - FIFOs, sockets, and device nodes
			// would block the scanner indefinitely. The type bits come
			// from the directory entry, still no stat.
			if !d.Type().IsRegular() {
				stats.NonRegular++
				return nil
			}

			// Stat only the survivors, for the size checks
			info, err := d.Info()
			if err != nil {
				stats.Unreadable++
				return nil
			}

			// Nothing to scan in an empty file
			if info.Size() == 0 {
				stats.Empty++
				return nil
			}

			// Skip files over max size
			if maxSizeBytes > 0 && info.Size() > maxSizeBytes {
				stats.TooLarge++
				if *verbose {
					fmt.Printf("Skipping large file: %s (%.2f MB)\n", path, float64(info.Size())/(1024*1024))
				}
				return nil
			}

			if !emit(path) {
				return filepath.SkipAll
			}
			return nil
		})

		if err != nil {
			return stats, err
		}
	}

	return stats, nil
}

// findFilesToScan materializes the discovery stream into a slice, for the
// clamscan batch path which needs complete --file-list chunks upfront.
func findFilesToScan(dirs []string, infectedDir string) ([]string, discoveryStats, error) {
	var allFiles []string
	stats, err := discoverFiles(dirs, infectedDir, func(path string) bool {
		allFiles = append(allFiles, path)
		return true
	})
	return allFiles, stats, err
}

// scanWithClamd scans one file over an established clamd connection - no
// subprocess and no per-file reconnect. With passFD the file is opened here
// and its descriptor handed to clamd; otherwise clamd opens the path itself.
func scanWithClamd(client *clamd.Client, file string, passFD bool) ScanResult {
	absFile, err := filepath.Abs(file)
	if err != nil {
		absFile = file // fallback to original
	}

	var res clamd.Result
	if passFD {
		res, err = client.ScanFile(absFile)
	} else {
		res, err = client.Scan(absFile)
	}
	if err != nil {
		return ScanResult{
			File:    file,
			IsClean: false,
			Message: res.Raw,
			Error:   err,
		}
	}

	sr := ScanResult{File: file, IsClean: res.Clean}
	// Only keep the raw reply when it matters; clean output is never
	// printed and would just hold buffers alive in the result channel.
	if !res.Clean {
		sr.Signature = res.Virus
		sr.Message = res.Raw
	}
	return sr
}

type verdict int

const (
	verdictClean verdict = iota
	verdictInfected
	verdictError
)

// parseClamscanLine classifies one line of clamscan output. Verdict lines
// look like "/path: OK", "/path: Sig FOUND", or "/path: msg ERROR";
// anything else (move notices, warnings) is not a per-file verdict.
func parseClamscanLine(line string) (file string, v verdict, ok bool) {
	switch {
	case strings.HasSuffix(line, ": OK"):
		return strings.TrimSuffix(line, ": OK"), verdictClean, true
	case strings.HasSuffix(line, " FOUND"):
		if i := strings.LastIndex(line, ": "); i != -1 {
			return line[:i], verdictInfected, true
		}
	case strings.HasSuffix(line, " ERROR"):
		if i := strings.LastIndex(line, ": "); i != -1 {
			return line[:i], verdictError, true
		}
	}
	return "", 0, false
}

// runClamscanBatch scans a chunk of files with a single clamscan process
// via --file-list, so the signature database loads once per process instead
// of once per file. Per-file results stream to the results channel as
// clamscan prints them. Quarantine is handled in Go by the result
// processor, identically for clamscan and clamd modes.
func runClamscanBatch(ctx context.Context, files []string, results chan<- ScanResult) error {
	listFile, err := os.CreateTemp("", "go-clam-list-*.txt")
	if err != nil {
		return fmt.Errorf("creating file list: %w", err)
	}
	defer os.Remove(listFile.Name())

	for _, f := range files {
		if _, err := fmt.Fprintln(listFile, f); err != nil {
			listFile.Close()
			return fmt.Errorf("writing file list: %w", err)
		}
	}
	if err := listFile.Close(); err != nil {
		return fmt.Errorf("closing file list: %w", err)
	}

	args := []string{
		"--no-summary",
		"--scan-mail=yes",
		"--scan-pdf=yes",
		"--scan-html=yes",
		"--scan-archive=yes",
		"--phishing-scan-urls=yes",
		"--file-list=" + listFile.Name(),
	}
	// Align the engine's own limits with -max-size: stock ClamAV caps
	// scanning at ~25MB, silently reporting bigger accepted files clean
	// after a partial scan. clamscan rejects values above 4000M.
	limitMB := *maxFileSize
	if limitMB <= 0 || limitMB > 4000 {
		limitMB = 4000
	}
	args = append(args,
		fmt.Sprintf("--max-filesize=%dM", limitMB),
		fmt.Sprintf("--max-scansize=%dM", limitMB),
	)

	cmd := exec.CommandContext(ctx, *clamscanPath, args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return err
	}

	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	seen := make(map[string]bool, len(files)) // files clamscan gave a verdict for
	for scanner.Scan() {
		line := scanner.Text()
		file, v, ok := parseClamscanLine(line)
		if !ok {
			continue
		}
		seen[file] = true
		result := ScanResult{File: file, IsClean: v == verdictClean}
		if v != verdictClean {
			result.Message = line
		}
		if v == verdictInfected {
			result.Signature = strings.TrimSuffix(line[len(file)+2:], " FOUND")
		}
		if v == verdictError {
			result.Error = fmt.Errorf("clamscan: %s", line)
		}
		select {
		case results <- result:
		case <-ctx.Done():
			cmd.Wait()
			return ctx.Err()
		}
	}

	err = cmd.Wait()
	// Exit code 1 just means infections were found; they were already
	// reported line by line.
	if exitErr, ok := err.(*exec.ExitError); ok && exitErr.ExitCode() == 1 {
		err = nil
	}
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err() // interrupted; reported by the summary, not per file
	}

	// clamscan died partway through its chunk. Report every file it never
	// reached as an error of its own, so the counts show how much of the
	// chunk went unscanned instead of a single error for the whole batch.
	missing := unscannedFiles(files, seen)
	for _, f := range missing {
		select {
		case results <- ScanResult{File: f, Error: fmt.Errorf("not scanned: clamscan exited before reaching %s", f)}:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return fmt.Errorf("clamscan failed (%d of %d files in its batch not scanned): %v (stderr: %s)",
		len(missing), len(files), err, strings.TrimSpace(stderr.String()))
}

// unscannedFiles returns the files in a batch that clamscan printed no
// verdict for. clamscan prints absolute, symlink-resolved paths, so both
// sides are normalized before comparing.
func unscannedFiles(files []string, seen map[string]bool) []string {
	got := make(map[string]bool, len(seen))
	for f := range seen {
		got[canonicalPath(f)] = true
	}
	var missing []string
	for _, f := range files {
		if !got[canonicalPath(f)] {
			missing = append(missing, f)
		}
	}
	return missing
}

// canonicalPath makes p absolute and resolves symlinks, falling back to
// the absolute (or original) path when resolution fails.
func canonicalPath(p string) string {
	abs, err := filepath.Abs(p)
	if err != nil {
		return p
	}
	if real, err := filepath.EvalSymlinks(abs); err == nil {
		return real
	}
	return abs
}

// splitChunks divides files into at most n roughly equal chunks.
func splitChunks(files []string, n int) [][]string {
	if n > len(files) {
		n = len(files)
	}
	chunks := make([][]string, 0, n)
	for i := 0; i < n; i++ {
		start := i * len(files) / n
		end := (i + 1) * len(files) / n
		if start < end {
			chunks = append(chunks, files[start:end])
		}
	}
	return chunks
}

func main() {
	flag.Parse()

	// -include already restricts scanning to the listed extensions, so a
	// simultaneous -exclude can never remove anything further; reject the
	// combination instead of silently ignoring one of them.
	if len(includeExt) > 0 && len(excludeExt) > 0 {
		logger.Fatalf("-include and -exclude cannot be used together")
	}

	// Validate directory input
	if len(dirs) == 0 {
		// If no directories specified, use current directory
		dirs = append(dirs, ".")
	}

	// Validate all directories exist
	for _, dir := range dirs {
		if _, err := os.Stat(dir); os.IsNotExist(err) {
			logger.Fatalf("Directory %s does not exist", dir)
		}
	}

	// If using clamd, verify the daemon is actually answering on the socket
	if *useClamd {
		client, err := clamd.Dial(*clamdSocket)
		if err != nil {
			logger.Fatalf("Cannot connect to clamd at %s: %v. Please ensure clamd is running or specify correct socket path with -socket", *clamdSocket, err)
		}
		client.Timeout = controlTimeout
		if err := client.Ping(); err != nil {
			client.Close()
			logger.Fatalf("clamd at %s did not answer PING: %v", *clamdSocket, err)
		}
		client.Close()
		fmt.Println(yellow("[*]"), "Using clamd socket at:", *clamdSocket)
		if *fdPass {
			fmt.Println(yellow("[*]"), "Passing open files to clamd (FILDES); clamd needs no file access of its own")
		}
		// clamd's limits come from clamd.conf, not from our flags
		if *maxFileSize == 0 || *maxFileSize > 25 {
			fmt.Println(yellow("[*]"), "Note: clamd's MaxFileSize/MaxScanSize (clamd.conf, default ~25MB) still apply - larger files may be only partially scanned")
		}
	}

	// Resolve the quarantine directory; create it only when quarantining
	infectedDir, err := infectedDirPath()
	if err != nil {
		logger.Fatalf("Failed to resolve infected directory: %v", err)
	}
	if *noQuarantine {
		fmt.Println(yellow("[*]"), "Quarantine disabled (-no-quarantine): infected files are reported but not moved")
	} else if err := ensureInfectedDir(infectedDir); err != nil {
		logger.Fatalf("Failed to check infected directory: %v", err)
	}

	// Setup context with cancellation
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Handle OS signals
	sigChan := make(chan os.Signal, 2) // room for the "quit now" second signal
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigChan
		logger.Println("Received termination signal. Finishing in-flight files... (signal again to quit immediately)")
		cancel()
		<-sigChan
		logger.Println("Second termination signal. Exiting immediately.")
		os.Exit(130)
	}()

	// Update virus definitions only when they are stale (>24h) or when
	// -update forces it; -fast skips the check entirely unless forced.
	if *forceUpdate || !*fastMode {
		runUpdate := *forceUpdate
		if !runUpdate {
			if age, err := definitionsAge(clamavDBDirs); err != nil {
				// Can't find the definitions - let freshclam sort it out
				runUpdate = true
			} else if age > 24*time.Hour {
				fmt.Println(yellow("[*]"), "Virus definitions are", age.Round(time.Hour), "old")
				runUpdate = true
			} else {
				fmt.Println(green("[+]"), "Virus definitions are fresh ("+age.Round(time.Minute).String()+" old), skipping update")
			}
		}

		if runUpdate {
			// run freshclam to update the virus definitions
			fmt.Println(yellow("[*]"), "Updating virus definitions")
			cmd := freshclamCommand(ctx)
			output, err := cmd.CombinedOutput()
			if err != nil {
				fmt.Println(red("[!]"), "Error updating virus definitions:", err.Error())
				fmt.Println(yellow("[*]"), "Continuing with scan using existing definitions")
			} else {
				if *verbose {
					fmt.Println(string(output))
				}
				// New definitions only take effect in the daemon after a
				// reload; without this, clamd keeps scanning with the old DB.
				if *useClamd {
					if c, cerr := clamd.Dial(*clamdSocket); cerr == nil {
						c.Timeout = controlTimeout
						if rerr := c.Reload(); rerr == nil {
							fmt.Println(yellow("[*]"), "clamd is reloading the virus database")
						}
						c.Close()
					}
				}
			}
		}
	}

	// set the number of threads based on the number of cores available
	maxThreads := getThreads()

	// create a wait group to wait for all the goroutines to finish
	var wg sync.WaitGroup

	// Scan outcome counters, owned by the result processor goroutine and
	// only read after <-processorDone.
	var filesProcessed, cleanCount, infectedCount, errorCount int64

	// clamd mode streams discovery straight into the workers: scanning
	// starts immediately and the file list is never held in memory; the
	// tracker renders as a running counter. clamscan batch mode still
	// materializes the list upfront because --file-list chunks need to
	// be complete before launch.
	var files []string
	var progressTracker *display.ProgressTracker

	if *useClamd {
		fmt.Println(yellow("[*]"), "Scanning while discovering files in:", dirs)
		progressTracker = display.NewProgressTracker(-1, *verbose)
	} else {
		fmt.Println(yellow("[*]"), "Discovering files in directories:", dirs)
		var skipStats discoveryStats
		files, skipStats, err = findFilesToScan(dirs, infectedDir)
		if err != nil {
			logger.Fatalf("Error finding files: %v", err)
		}
		if len(files) == 0 {
			fmt.Println(yellow("[*]"), "No files found to scan in directories:", dirs)
			if skipStats.Total() > 0 {
				fmt.Println(yellow("[*]"), "Skipped", skipStats.Total(), "files:", skipStats.String())
			}
			os.Exit(0)
		}
		fmt.Println(yellow("[*]"), "Found", len(files), "files to scan")
		if skipStats.Total() > 0 {
			fmt.Println(yellow("[*]"), "Skipped", skipStats.Total(), "files:", skipStats.String())
		}
		progressTracker = display.NewProgressTracker(len(files), *verbose)
	}

	// Channel for results to avoid console output issues
	resultChan := make(chan ScanResult, maxThreads*4) // Increased buffer

	// Start result processor; processorDone closes once every queued
	// result has been handled, so no output is lost at shutdown.
	processorDone := make(chan struct{})
	go func() {
		defer close(processorDone)
		for result := range resultChan {
			if result.File != "" {
				filesProcessed++
			}
			if result.Error != nil {
				errorCount++
				progressTracker.LogResult("Error scanning: "+result.Error.Error(), false, true)
			} else if result.IsClean {
				cleanCount++
				progressTracker.LogResult("File is clean: "+result.File, true, false)
			} else {
				infectedCount++
				progressTracker.LogResult(infectedMessage(result), false, false)
				if *verbose {
					fmt.Println(result.Message)
				}
				// Quarantine in Go so clamscan and clamd modes behave
				// identically.
				if *noQuarantine {
					continue
				}
				dest, qerr := quarantine(result.File, infectedDir, result.Signature)
				if dest != "" {
					progressTracker.LogInfo("Quarantined: " + result.File + " -> " + dest)
				}
				if qerr != nil {
					errorCount++
					progressTracker.LogInfo("Failed to quarantine " + result.File + ": " + qerr.Error())
				}
			}
		}
	}()

	if *useClamd {
		// Worker pool over persistent clamd connections - one connection
		// per worker, no subprocess per file.
		workerPool := make(chan string, maxThreads*2) // File queue

		for i := 0; i < maxThreads; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()

				client, err := clamd.Dial(*clamdSocket)
				if err != nil {
					// Keep draining the queue so the scan completes with
					// visible errors instead of hanging.
					for file := range workerPool {
						select {
						case resultChan <- ScanResult{File: file, Error: fmt.Errorf("connecting to clamd: %w", err)}:
						case <-ctx.Done():
							return
						}
					}
					return
				}
				defer client.Close()
				client.Timeout = *clamdTimeout

				for file := range workerPool {
					result := scanWithClamd(client, file, *fdPass)
					select {
					case resultChan <- result:
					case <-ctx.Done():
						return
					}
				}
			}()
		}

		// Stream discovery straight into the worker pool; scanning is
		// already underway while the walk is still running.
		go func() {
			defer close(workerPool)
			found := 0
			skipStats, derr := discoverFiles(dirs, infectedDir, func(path string) bool {
				select {
				case workerPool <- path:
					found++
					return true
				case <-ctx.Done():
					return false
				}
			})
			if derr != nil && ctx.Err() == nil {
				select {
				case resultChan <- ScanResult{Error: fmt.Errorf("file discovery: %w", derr)}:
				case <-ctx.Done():
				}
			}
			progressTracker.SetTotal(found)
			msg := fmt.Sprintf("Discovery complete: %d files to scan", found)
			if skipStats.Total() > 0 {
				msg += fmt.Sprintf(" (skipped %d: %s)", skipStats.Total(), skipStats.String())
			}
			progressTracker.LogInfo(msg)
		}()
	} else {
		// Batch mode: split the file list across a few clamscan processes.
		// Each process loads the signature database once for its whole
		// chunk instead of once per file.
		chunks := splitChunks(files, maxThreads)
		fmt.Println(yellow("[*]"), "Starting", len(chunks), "clamscan batch(es); each loads the virus database once")

		for _, chunk := range chunks {
			chunk := chunk
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := runClamscanBatch(ctx, chunk, resultChan); err != nil && ctx.Err() == nil {
					select {
					case resultChan <- ScanResult{Error: err}:
					case <-ctx.Done():
					}
				}
			}()
		}
	}

	// Wait for all workers to complete, then for the result processor to
	// drain every queued result.
	wg.Wait()
	close(resultChan)
	<-processorDone

	// Show final statistics; a cancelled scan is incomplete and says so
	interrupted := ctx.Err() != nil
	progressTracker.Finish(filesProcessed, cleanCount, infectedCount, errorCount, interrupted)

	if code := exitCode(infectedCount, errorCount, interrupted); code != 0 {
		os.Exit(code)
	}
}
