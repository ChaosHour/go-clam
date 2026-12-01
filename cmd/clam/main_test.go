package main

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestParseClamscanLine(t *testing.T) {
	tests := []struct {
		line     string
		wantFile string
		wantV    verdict
		wantOK   bool
	}{
		{"/tmp/file.txt: OK", "/tmp/file.txt", verdictClean, true},
		{"/tmp/eicar.com: Eicar-Signature FOUND", "/tmp/eicar.com", verdictInfected, true},
		{"/tmp/locked: Access denied. ERROR", "/tmp/locked", verdictError, true},
		{"/tmp/eicar.com: moved to '/home/u/infected/eicar.com'", "", 0, false},
		{"", "", 0, false},
		{"LibClamAV Warning: something", "", 0, false},
	}
	for _, tt := range tests {
		file, v, ok := parseClamscanLine(tt.line)
		if ok != tt.wantOK || file != tt.wantFile || (ok && v != tt.wantV) {
			t.Errorf("parseClamscanLine(%q) = (%q, %v, %v), want (%q, %v, %v)",
				tt.line, file, v, ok, tt.wantFile, tt.wantV, tt.wantOK)
		}
	}
}

func TestSplitChunks(t *testing.T) {
	files := []string{"a", "b", "c", "d", "e"}

	chunks := splitChunks(files, 2)
	if len(chunks) != 2 {
		t.Fatalf("expected 2 chunks, got %d", len(chunks))
	}
	total := 0
	for _, c := range chunks {
		total += len(c)
	}
	if total != len(files) {
		t.Errorf("chunks cover %d files, want %d", total, len(files))
	}

	// More chunks than files must not create empty chunks
	chunks = splitChunks(files, 10)
	if len(chunks) != len(files) {
		t.Errorf("expected %d chunks, got %d", len(files), len(chunks))
	}
	for i, c := range chunks {
		if len(c) == 0 {
			t.Errorf("chunk %d is empty", i)
		}
	}

	if got := splitChunks(nil, 4); len(got) != 0 {
		t.Errorf("expected no chunks for empty input, got %d", len(got))
	}
}

func TestFindFilesToScan(t *testing.T) {
	dir := t.TempDir()
	quarantineDir := filepath.Join(dir, "infected")
	if err := os.Mkdir(quarantineDir, 0755); err != nil {
		t.Fatal(err)
	}

	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	write("scan-me.txt", "content")
	write("empty.txt", "")
	write("infected/sample.bin", "quarantined - must not be rescanned")
	if err := syscall.Mkfifo(filepath.Join(dir, "pipe.fifo"), 0644); err != nil {
		t.Fatal(err)
	}

	files, stats, err := findFilesToScan([]string{dir}, quarantineDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 || filepath.Base(files[0]) != "scan-me.txt" {
		t.Errorf("expected only scan-me.txt, got %v", files)
	}
	if stats.Empty != 1 {
		t.Errorf("expected 1 empty skip, got %d", stats.Empty)
	}
	if stats.NonRegular != 1 {
		t.Errorf("expected 1 non-regular skip, got %d", stats.NonRegular)
	}
	if got := stats.Total(); got != 2 {
		t.Errorf("expected 2 total skips, got %d (%s)", got, stats)
	}
}

func TestDefinitionsAge(t *testing.T) {
	dir := t.TempDir()

	if _, err := definitionsAge([]string{dir}); err == nil {
		t.Error("expected an error when no definition files exist")
	}

	daily := filepath.Join(dir, "daily.cvd")
	if err := os.WriteFile(daily, []byte("db"), 0644); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(daily, old, old); err != nil {
		t.Fatal(err)
	}

	age, err := definitionsAge([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	if age < 47*time.Hour || age > 49*time.Hour {
		t.Errorf("expected ~48h age, got %s", age)
	}

	// A newer daily.cld must win over the older daily.cvd
	cld := filepath.Join(dir, "daily.cld")
	if err := os.WriteFile(cld, []byte("db"), 0644); err != nil {
		t.Fatal(err)
	}
	age, err = definitionsAge([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	if age > time.Hour {
		t.Errorf("expected fresh age from newest file, got %s", age)
	}
}

func TestDiscoverFilesStream(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"a.txt", "b.txt", "c.txt"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0644); err != nil {
			t.Fatal(err)
		}
	}

	// Files arrive through the emit callback as discovery runs
	var streamed []string
	stats, err := discoverFiles([]string{dir}, filepath.Join(dir, "no-quarantine"), func(p string) bool {
		streamed = append(streamed, p)
		return true
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(streamed) != 3 {
		t.Errorf("expected 3 streamed files, got %d: %v", len(streamed), streamed)
	}
	if stats.Total() != 0 {
		t.Errorf("expected no skips, got %d (%s)", stats.Total(), stats)
	}

	// Returning false must stop the walk immediately (cancelled scan)
	calls := 0
	_, err = discoverFiles([]string{dir}, filepath.Join(dir, "no-quarantine"), func(p string) bool {
		calls++
		return false
	})
	if err != nil {
		t.Fatalf("early stop must not report an error, got %v", err)
	}
	if calls != 1 {
		t.Errorf("expected walk to stop after 1 emit, got %d", calls)
	}
}

func TestQuarantine(t *testing.T) {
	src := t.TempDir()
	qdir := t.TempDir()

	file := filepath.Join(src, "bad.bin")
	if err := os.WriteFile(file, []byte("payload"), 0644); err != nil {
		t.Fatal(err)
	}

	dest, err := quarantine(file, qdir, "Eicar-Test-Signature")
	if err != nil {
		t.Fatalf("quarantine failed: %v", err)
	}
	if dest != filepath.Join(qdir, "bad.bin") {
		t.Errorf("unexpected destination: %s", dest)
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Error("original file still exists after quarantine")
	}
	if data, err := os.ReadFile(dest); err != nil || string(data) != "payload" {
		t.Errorf("quarantined content wrong: %q err=%v", data, err)
	}

	// A second file with the same name must get a suffix, not overwrite
	if err := os.WriteFile(file, []byte("payload2"), 0644); err != nil {
		t.Fatal(err)
	}
	dest2, err := quarantine(file, qdir, "Eicar-Test-Signature")
	if err != nil {
		t.Fatalf("second quarantine failed: %v", err)
	}
	if dest2 == dest {
		t.Error("second quarantine overwrote the first entry")
	}
	if data, _ := os.ReadFile(dest); string(data) != "payload" {
		t.Error("first quarantined file was modified")
	}
}

func TestInfectedMessage(t *testing.T) {
	if got, want := infectedMessage(ScanResult{File: "/d/eicar", Signature: "Eicar-Test-Signature"}),
		"File is infected: /d/eicar (Eicar-Test-Signature)"; got != want {
		t.Errorf("with signature: got %q, want %q", got, want)
	}
	if got, want := infectedMessage(ScanResult{File: "/d/eicar"}), "File is infected: /d/eicar"; got != want {
		t.Errorf("without signature: got %q, want %q", got, want)
	}
}

func TestQuarantineHardening(t *testing.T) {
	src := t.TempDir()
	qdir := t.TempDir()

	file := filepath.Join(src, "bad.sh")
	if err := os.WriteFile(file, []byte("#!/bin/sh\n"), 0755); err != nil {
		t.Fatal(err)
	}
	dest, err := quarantine(file, qdir, "Unix.Test.Sig")
	if err != nil {
		t.Fatalf("quarantine failed: %v", err)
	}

	// The quarantined file must no longer be executable or writable
	info, err := os.Stat(dest)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0400 {
		t.Errorf("quarantined file mode = %o, want 400", perm)
	}

	// The manifest records time, signature, original path, destination
	data, err := os.ReadFile(filepath.Join(qdir, manifestName))
	if err != nil {
		t.Fatalf("manifest not written: %v", err)
	}
	fields := strings.Split(strings.TrimSuffix(string(data), "\n"), "\t")
	if len(fields) != 4 {
		t.Fatalf("manifest line has %d fields, want 4: %q", len(fields), data)
	}
	if _, err := time.Parse(time.RFC3339, fields[0]); err != nil {
		t.Errorf("manifest time not RFC 3339: %q", fields[0])
	}
	if fields[1] != "Unix.Test.Sig" || fields[2] != file || fields[3] != dest {
		t.Errorf("manifest fields wrong: %q", fields)
	}
	if info, err := os.Stat(filepath.Join(qdir, manifestName)); err == nil && info.Mode().Perm() != 0600 {
		t.Errorf("manifest mode = %o, want 600", info.Mode().Perm())
	}

	// A second quarantine appends rather than overwriting
	if err := os.WriteFile(file, []byte("again"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := quarantine(file, qdir, "Unix.Test.Sig"); err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(filepath.Join(qdir, manifestName))
	if n := strings.Count(string(data), "\n"); n != 2 {
		t.Errorf("manifest has %d lines after two quarantines, want 2", n)
	}
}

func TestQuarantineNeverOverwritesManifest(t *testing.T) {
	src := t.TempDir()
	qdir := t.TempDir()

	// An infected file that happens to share the manifest's name must get
	// a suffix even before the manifest exists
	file := filepath.Join(src, manifestName)
	if err := os.WriteFile(file, []byte("payload"), 0644); err != nil {
		t.Fatal(err)
	}
	dest, err := quarantine(file, qdir, "Sig")
	if err != nil {
		t.Fatalf("quarantine failed: %v", err)
	}
	if dest == filepath.Join(qdir, manifestName) {
		t.Fatal("infected file was written to the manifest path")
	}
	if data, _ := os.ReadFile(dest); string(data) != "payload" {
		t.Errorf("quarantined content wrong: %q", data)
	}
	data, _ := os.ReadFile(filepath.Join(qdir, manifestName))
	if strings.Contains(string(data), "payload") || !strings.Contains(string(data), dest) {
		t.Errorf("manifest content wrong: %q", data)
	}
}

func TestEnsureInfectedDir(t *testing.T) {
	// Creates a missing directory as 0700
	dir := filepath.Join(t.TempDir(), "infected")
	if err := ensureInfectedDir(dir); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(dir); err != nil || info.Mode().Perm() != 0700 {
		t.Fatalf("new dir: info=%v err=%v, want mode 700", info, err)
	}

	// Tightens an existing world-readable directory
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := ensureInfectedDir(dir); err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(dir); info.Mode().Perm() != 0700 {
		t.Errorf("existing dir mode = %o, want 700", info.Mode().Perm())
	}

	// Rejects a regular file in the way
	file := filepath.Join(t.TempDir(), "infected")
	if err := os.WriteFile(file, nil, 0644); err != nil {
		t.Fatal(err)
	}
	if err := ensureInfectedDir(file); err == nil {
		t.Error("expected an error when the path is a regular file")
	}
}

func TestExitCode(t *testing.T) {
	tests := []struct {
		name           string
		infected, errs int64
		interrupted    bool
		want           int
	}{
		{"clean", 0, 0, false, 0},
		{"infected", 2, 0, false, 1},
		{"errors", 0, 3, false, 2},
		{"infected and errors", 1, 1, false, 1},
		{"interrupted clean", 0, 0, true, 130},
		{"interrupted with errors", 0, 1, true, 130},
		{"interrupted with infections", 1, 0, true, 1},
	}
	for _, tt := range tests {
		if got := exitCode(tt.infected, tt.errs, tt.interrupted); got != tt.want {
			t.Errorf("%s: exitCode = %d, want %d", tt.name, got, tt.want)
		}
	}
}

// fakeClamscan installs a stand-in clamscan that prints an OK verdict for
// the first `answered` files of its --file-list and then exits with code.
func fakeClamscan(t *testing.T, answered, code int) {
	t.Helper()
	script := filepath.Join(t.TempDir(), "clamscan")
	body := `#!/bin/sh
for a; do case $a in --file-list=*) list=${a#--file-list=};; esac; done
head -n ` + strconv.Itoa(answered) + ` "$list" | while IFS= read -r f; do echo "$f: OK"; done
echo "LibClamAV Error: simulated crash" >&2
exit ` + strconv.Itoa(code) + "\n"
	if err := os.WriteFile(script, []byte(body), 0755); err != nil {
		t.Fatal(err)
	}
	old := *clamscanPath
	*clamscanPath = script
	t.Cleanup(func() { *clamscanPath = old })
}

// runBatch runs one clamscan batch and collects everything it reports.
func runBatch(t *testing.T, files []string) ([]ScanResult, error) {
	t.Helper()
	results := make(chan ScanResult, len(files)*2)
	err := runClamscanBatch(context.Background(), files, results)
	close(results)
	var got []ScanResult
	for r := range results {
		got = append(got, r)
	}
	return got, err
}

func batchFiles(t *testing.T, n int) []string {
	t.Helper()
	dir := t.TempDir()
	var files []string
	for i := 0; i < n; i++ {
		f := filepath.Join(dir, "f"+strconv.Itoa(i))
		if err := os.WriteFile(f, []byte("x"), 0644); err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}
	return files
}

// When clamscan dies partway, every file it never reached is reported as
// its own error, so the summary counts show the unscanned part.
func TestRunClamscanBatchReportsUnscannedFiles(t *testing.T) {
	files := batchFiles(t, 3)
	fakeClamscan(t, 1, 2)

	got, err := runBatch(t, files)
	if err == nil || !strings.Contains(err.Error(), "2 of 3 files") {
		t.Fatalf("expected a batch error naming 2 of 3 unscanned files, got %v", err)
	}
	if !strings.Contains(err.Error(), "simulated crash") {
		t.Errorf("batch error should include clamscan's stderr: %v", err)
	}

	var clean, unscanned []string
	for _, r := range got {
		switch {
		case r.Error != nil && strings.Contains(r.Error.Error(), "not scanned"):
			unscanned = append(unscanned, r.File)
		case r.IsClean:
			clean = append(clean, r.File)
		default:
			t.Errorf("unexpected result: %+v", r)
		}
	}
	if len(clean) != 1 || len(unscanned) != 2 {
		t.Fatalf("got %d clean and %d unscanned, want 1 and 2", len(clean), len(unscanned))
	}
	if unscanned[0] != files[1] || unscanned[1] != files[2] {
		t.Errorf("unscanned files = %v, want %v", unscanned, files[1:])
	}
}

// A successful batch, including exit code 1 (infections found), reports
// no extra per-file errors.
func TestRunClamscanBatchSuccessHasNoUnscanned(t *testing.T) {
	for _, code := range []int{0, 1} {
		files := batchFiles(t, 3)
		fakeClamscan(t, 3, code)
		got, err := runBatch(t, files)
		if err != nil {
			t.Errorf("exit %d: unexpected error %v", code, err)
		}
		if len(got) != 3 {
			t.Errorf("exit %d: got %d results, want 3", code, len(got))
		}
		for _, r := range got {
			if r.Error != nil {
				t.Errorf("exit %d: unexpected per-file error %v", code, r.Error)
			}
		}
	}
}

// clamscan prints absolute, symlink-resolved paths; files listed through a
// relative or symlinked path must still match their verdicts.
func TestUnscannedFiles(t *testing.T) {
	real := t.TempDir()
	if r, err := filepath.EvalSymlinks(real); err == nil {
		real = r
	}
	for _, name := range []string{"a", "b"} {
		if err := os.WriteFile(filepath.Join(real, name), nil, 0644); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}

	listed := []string{filepath.Join(link, "a"), filepath.Join(link, "b")}
	seen := map[string]bool{filepath.Join(real, "a"): true}
	got := unscannedFiles(listed, seen)
	if len(got) != 1 || got[0] != listed[1] {
		t.Errorf("unscannedFiles = %v, want [%s]", got, listed[1])
	}
}
