# go-clam

A high-performance wrapper for ClamAV.

## Installation

### Prerequisites

1. Make sure you have ClamAV installed on your system:

   ```bash
   # On macOS with Homebrew
   brew install clamav

   # On Ubuntu/Debian
   sudo apt-get install clamav clamav-daemon
   ```

2. Build the go-clam binary:

   ```bash
   make build
   ```

## Performance Tips

For best performance, use the following options:

1. **Use clamd**: The ClamAV daemon is much faster than clamscan. go-clam talks to the daemon directly over its Unix socket (one persistent connection per worker, no subprocess per file) and streams files into the scanners while discovery is still walking the tree, so scanning starts immediately.

   ```bash
   ./bin/go-clam -clamd
   ```

   In non-clamd mode, go-clam batches files into a few `clamscan --file-list` processes so the signature database loads once per process instead of once per file. It is still much slower than clamd because each process must load the full database (~10s, ~1.5GB RAM) before scanning starts.

2. **Filter files by extension**: Only scan files that might contain viruses

   ```bash
   ./bin/go-clam -include exe -include dll -include js
   ```

3. **Skip large files**: Set a maximum file size to scan

   ```bash
   ./bin/go-clam -max-size 50  # Skip files larger than 50MB
   ```

4. **Skip hidden files**: Hidden files are rarely infected

   ```bash
   ./bin/go-clam -skip-hidden
   ```

5. **Adjust concurrency**: For very large storage systems, increase concurrency

   ```bash
   ./bin/go-clam -concurrency 16
   ```

6. **Virus definition updates are automatic and cheap**: go-clam checks the age of your definition files and only runs freshclam when they are older than 24 hours. Use `-update` to force an update, or `-fast` to skip the check entirely. In clamd mode, a successful update also triggers a daemon database reload so the new signatures take effect immediately.

## Performance Tuning

### Thread Management

By default, go-clam intelligently sets the number of threads to half your CPU cores (e.g., 6 threads for a 12-core machine). This default is balanced to:

- Provide good scanning performance
- Avoid overwhelming your system
- Leave CPU resources for other tasks
- Account for I/O bottlenecks in scanning

This is optimal for most systems, but you can adjust this with the `-concurrency` flag:

```bash
# For dedicated scanning servers, use more threads
./bin/go-clam -concurrency 10 -d /path/to/scan

# For background scanning on active workstations, use fewer threads
./bin/go-clam -concurrency 3 -d /path/to/scan
```

### When to adjust concurrency

- **Increase threads**: On servers dedicated to scanning with fast storage (SSDs)
- **Decrease threads**: When running on machines that need to stay responsive for other tasks
- **Use default (half cores)**: For most general scanning tasks

## File Selection and Counting

When comparing `ls` output to the files go-clam reports, you might notice a difference (e.g., `ls` shows 79 files but go-clam scans 65). This is because go-clam:

- Skips directories (only scans actual files)
- Skips non-regular files (FIFOs, sockets, device nodes) and empty files
- Skips the quarantine directory (`~/infected`) if it is inside a scanned path
- By default, skips files larger than 100MB (configurable with `-max-size`)
- Applies extension filters if you use `-include` or `-exclude`
- May skip files it can't access due to permissions

go-clam prints a per-reason breakdown of skipped files after discovery, e.g.:

```
[*] Found 65 files to scan
[*] Skipped 14 files: 2 unreadable, 1 non-regular, 3 empty, 5 over max-size, 3 extension-filtered
```

### Filtering notes

- `-include` and `-exclude` cannot be combined: `-include` already restricts scanning to the listed extensions, so an additional `-exclude` could never remove anything further. go-clam exits with an error if both are given.
- When `-include` is used, files **without** any extension are skipped, since they can never match an extension list. Drop `-include` to scan extensionless files.
- Symbolic links are never followed. A symlink to a file or directory outside the scanned tree is counted as "non-regular" and skipped; scan the link target's location directly if you need it covered.
- Exit codes follow the clamscan convention: `0` = all clean, `1` = infections found, `2` = errors occurred. An interrupted scan (Ctrl-C / SIGTERM) exits `130` so a partial scan never reads as clean; infections found before the interruption still exit `1`. The first signal lets in-flight files finish; a second one quits immediately. Cron jobs and CI pipelines can react to these directly.

## Using Multiple Directories

You can scan multiple directories by specifying the `-d` flag multiple times:

```bash
./bin/go-clam -d /path/to/dir1 -d /path/to/dir2
```

## Understanding the Output

When running a scan in clamscan mode, you'll see:

```bash
[+] Virus definitions are fresh (2h30m0s old), skipping update
[*] Discovering files in directories: [your-directory-path]
[*] Found X files to scan
[*] Skipped N files: 1 non-regular, 2 empty, 3 over max-size
Number of CPU cores: Y
Number of threads to use: Z
[*] Starting Z clamscan batch(es); each loads the virus database once

Scanning files  XX% ==============================---------- (N/T) [Time:Remaining]
```

In clamd mode, scanning starts while discovery is still running, so the progress display is a running counter and the file count arrives mid-scan:

```bash
[*] Scanning while discovering files in: [your-directory-path]
| Scanning files (N/-) [Time]
[*] Discovery complete: X files to scan (skipped N: 1 non-regular, 1 empty)
```

- Files detected as infected are shown in red with the matching signature (`File is infected: <file> (<signature>)`) and quarantined immediately (`Quarantined: <file> -> ~/infected/<file>`), unless `-no-quarantine` is set (see [Quarantine](#quarantine))
- At the end of the scan you'll see performance statistics and per-verdict counts:

```bash
[+] Scan complete. Scanned 201 files in 480ms (418.71 files/sec)
    Clean: 200   Infected: 1   Errors: 0
```

- An interrupted scan ends with `[!] Scan interrupted - results are incomplete.` instead of `Scan complete`. Press Ctrl-C a second time to quit without waiting for in-flight files.
- If a `clamscan` process dies partway through its batch (database load failure, killed for memory), every file it never reached is reported as `Error scanning: not scanned: clamscan exited before reaching <file>`, so the error count shows exactly how much went unscanned
- The exit code reflects the outcome: `0` all clean, `1` infections found, `2` errors occurred, `130` interrupted before finishing

## Quarantine

By default every detection is moved into `~/infected`:

- The directory is created with mode `0700`; an existing, more open directory is tightened to `0700`.
- Each quarantined file is made read-only for its owner (`0400`), so it can no longer be executed.
- A name collision gets a numeric suffix (`eicar.com.1`) instead of overwriting an earlier entry.
- Every move is appended to `~/infected/quarantine.log` as a tab-separated line: time (RFC 3339), signature, original absolute path, quarantined path. Use it to restore a false positive:

```bash
# Show where quarantined files came from
column -t -s $'\t' ~/infected/quarantine.log

# Restore one (after confirming it is a false positive)
chmod 600 ~/infected/report.pdf && mv ~/infected/report.pdf /original/path/report.pdf
```

Use `-no-quarantine` to only report detections without moving anything. That's the safer choice for a first scan of a new tree, and when scanning application data stores such as `~/Library/Mail` or `~/Library/Messages`, where moving a file out can damage the app's database. The exit code is still `1` when infections are found.

## Recommended Scanning Strategy

For optimal performance and thorough scanning:

```bash
# Fast initial scan for common threats
./bin/go-clam -clamd -include exe -include dll -include js -include pdf -include doc -include docx -d /path/to/scan

# For a more thorough scan if needed
./bin/go-clam -clamd -max-size 100 -d /path/to/scan
```

## Common Usage Examples

```bash
# Scan with a larger maximum file size (500 MB)
./bin/go-clam -max-size 500 -d /path/to/scan

# go-clam scans subdirectories by default
# (recursive scanning is built-in, no additional flags needed)
```

## Using clamd for Faster Scanning

The `-clamd` option significantly improves scanning speed, but requires proper setup.

Each file gets at most `-clamd-timeout` (default `5m`) for clamd to answer. A file that takes longer, such as a pathological archive, is reported as `clamd did not answer within 5m0s` and the worker moves on, rather than hanging the scan. It is not retried, since it would most likely time out again. Raise the limit for very large archives, or use `-clamd-timeout 0` to wait indefinitely. With `-fdpass`, a path that turned into a FIFO or device after discovery is rejected as `not a regular file` instead of being handed to clamd.

### Setting up clamd on macOS

1. Install ClamAV with Homebrew:

```bash
   brew install clamav
   ```

2.Configure clamd:

```bash
   # Edit the example configuration files
   cd /usr/local/etc/clamav/
   sudo cp freshclam.conf.sample freshclam.conf
   sudo cp clamd.conf.sample clamd.conf
   
   # Edit the configuration files to uncomment the Example line
   sudo sed -i '' 's/^Example/#Example/' freshclam.conf
   sudo sed -i '' 's/^Example/#Example/' clamd.conf
   ```

3.Start the service using Homebrew:

```bash
   # Start as a regular user (recommended for most cases)
   brew services start clamav
   
   # Only use sudo if you need it to start at system boot
   # Note: This changes ownership of some paths to root which can cause issues with brew upgrades
   # sudo brew services start clamav
   
   # Alternatively, run it in the foreground for testing
   # /usr/local/opt/clamav/sbin/clamd --foreground
   ```

4.Fix socket permissions:

```bash
   # Check the current socket configuration
   grep LocalSocket /usr/local/etc/clamav/clamd.conf
   # This shows: LocalSocket /usr/local/var/run/clamav/clamd.sock
   
   # Create the directory if it doesn't exist
   sudo mkdir -p /usr/local/var/run/clamav/
   
   # Fix permissions so your user can access it
   sudo chown -R $(whoami) /usr/local/var/run/clamav/
   
   # Restart the service
   brew services restart clamav
   
   # Verify the socket is created and accessible
   ls -l /usr/local/var/run/clamav/
   ```

5.Use the socket path with go-clam:

```bash
   # Correct way to specify the socket path (no need for $() syntax)
   ./bin/go-clam -clamd -socket=/usr/local/var/run/clamav/clamd.sock -d /path/to/scan
   
   # Alternative with quoted path if it contains special characters
   ./bin/go-clam -clamd -socket "/usr/local/var/run/clamav/clamd.sock" -d /path/to/scan
   
   # DO NOT use this syntax (this will cause "permission denied" errors)
   # ./bin/go-clam -clamd -socket=$(/usr/local/var/run/clamav/clamd.sock) -d /path/to/scan
```

**File access in clamd mode:** by default go-clam opens each file itself and passes the open descriptor to clamd (the protocol's `FILDES` command, the same thing `clamdscan --fdpass` does). clamd therefore scans exactly what *you* can read, and needs no permissions of its own. This matters on macOS, where privacy protection (TCC) blocks the Homebrew clamd service from `~/Library/Mail`, `~/Library/Messages`, `~/Library/Safari`, and similar folders even though it runs as your user. Use `-fdpass=false` to send paths instead and let clamd open the files, for example when clamd runs as a dedicated user that should only see what it is allowed to.

### Setting up clamd on Linux

1. Install ClamAV and the daemon:

```bash
   sudo apt-get install clamav clamav-daemon
   ```

2.Start the service:

```bash
   sudo systemctl start clamav-daemon
   ```

3.Check the socket path:

```bash
   ls /var/run/clamav/
   ```

4.Use with go-clam:

```bash
   ./bin/go-clam -clamd -d /path/to/scan
   ```

## Running as User vs. Root

### Best Practice: Run as a Regular User

For most personal scanning needs, you should run go-clam as a regular user:

```bash
./bin/go-clam -d ~/Downloads
```

**Benefits of running as a regular user:**

- More secure - follows the principle of least privilege
- No risk of accidentally modifying system files
- Safe for automated/scheduled scans

**When user-level scanning is sufficient:**

- Scanning your home directory or personal files
- Checking downloaded files before using them
- Regular maintenance scans of your user data

### When Root Access is Necessary

Root access should only be used when you need to scan system directories:

```bash
sudo ./bin/go-clam -d /var/www -d /etc
```

**Important safety precautions when running as root:**

- Be extremely careful with the `-max-size` and exclude settings
- Use `-no-quarantine` when scanning system files, so detections are reported instead of moved
- Always review the results carefully before taking action

**Note:** When running with sudo, the infected files will be moved to the root user's ~/infected directory, not your user's home directory.

## Troubleshooting

### Clean Files Reported as Infected in clamd Mode

Versions before this fix could flag clean files (README.md, `.go` sources, and similar) as infected during long `-clamd` scans that also hit unreadable or vanished files. clamd 1.5 answers a `SCAN` of such a file with **two** ERROR replies inside an IDSESSION. The old client read only one, so the leftover reply shifted every later verdict on that worker's connection onto the wrong file. A real detection could also be reported as clean.

The client now matches every reply to its request id, discards duplicates, and accepts a verdict only when the reply names the scanned file. To double-check a reported hit, scan the original path through the daemon:

```bash
clamdscan --fdpass /path/to/flagged/file
```

Files quarantined by an affected version can be rescanned in `~/infected` with `clamscan ~/infected/*` and restored if clean. Files quarantined by current versions are listed with their original path in `~/infected/quarantine.log` (see [Quarantine](#quarantine)).

### Many "Operation not permitted" / "Can't open file" Errors in clamd Mode

With `-fdpass=false`, clamd opens every file itself. On macOS the daemon lacks Full Disk Access, so a home-directory scan reports thousands of errors such as:

```text
[!] Error scanning: clamd: ~/Library/Safari/...: File path check failure: Operation not permitted. ERROR
```

Keep the default `-fdpass` so go-clam opens the files and hands them to clamd. Alternatively, grant clamd Full Disk Access (System Settings → Privacy & Security → Full Disk Access, add `/usr/local/Cellar/clamav/<version>/sbin/clamd`, then `brew services restart clamav`), but that has to be redone after each `brew upgrade clamav`. Remaining `open …: permission denied` errors with `-fdpass` are files your own user cannot read; run as root only if you need those.

### ClamAV Socket Connection Issues

If you see the error "ClamAV socket not found" even when the socket file exists:

```bash
# Verify the socket exists and has correct permissions
ls -lrt /usr/local/var/run/clamav/clamd.sock
# Should show something like: srw-rw-rw- 1 username admin 0 Jun 9 11:00 /usr/local/var/run/clamav/clamd.sock

# Check if clamd is actually running
ps aux | grep clamd

# Restart clamd and verify it's running
brew services restart clamav
brew services list | grep clamav

# Test the socket directly with nc
echo PING | nc -U /usr/local/var/run/clamav/clamd.sock
# Should respond with "PONG"

# Try using clamdscan directly to test if it can connect
clamdscan --version

# If all else fails, try running clamd manually to see any error messages
/usr/local/opt/clamav/sbin/clamd --foreground
```

If the socket exists but go-clam still can't connect, it might be a SELinux or extended attributes issue. Try:

```bash
# Remove extended attributes from the socket directory
sudo xattr -r -d com.apple.quarantine /usr/local/var/run/clamav/

# Restart clamd one more time
brew services restart clamav
```

### Advanced Socket Troubleshooting

If all the standard checks pass (socket exists, clamd is running, `nc` can connect, clamdscan works) but go-clam still can't connect:

```bash
# Make sure the socket permissions are correct
sudo chmod 666 /usr/local/var/run/clamav/clamd.sock

# Try with the absolute path to the socket
./bin/go-clam -clamd -socket=$(realpath /usr/local/var/run/clamav/clamd.sock) -d /path/to/scan

# Check if SELinux or macOS security features are blocking socket access
# On macOS, try:
sudo csrutil status
sudo spctl --status

# Try building go-clam with debug flags and running it with increased verbosity
go build -o bin/go-clam-debug cmd/clam/main.go
./bin/go-clam-debug -clamd -socket=/usr/local/var/run/clamav/clamd.sock -v -d /path/to/scan
```

If you're still encountering socket connection issues, you can fall back to using regular clamscan mode which doesn't require the socket:

```bash
# Fall back to regular clamscan mode
./bin/go-clam -d /path/to/scan
```

### About the old "exit status 2" clamdscan errors

Older versions of go-clam shelled out to `clamdscan` for every file, which could fail with "exit status 2" when the clamdscan CLI options (`--stream`/`--fdpass`) didn't match the installed ClamAV version. go-clam now speaks the clamd socket protocol directly and never invokes clamdscan, so these errors can no longer occur. If you see scan errors in clamd mode today, they come from the daemon itself (permissions, limits) - the error message includes clamd's reply, e.g. `lstat() failed: Permission denied. ERROR` means the clamd process cannot read the file being scanned (see the socket permissions section above).

## All Options

```bash
Usage of go-clam:
  -d value
        Directory to scan (can be specified multiple times)
  -clamscan string
        Path to clamscan binary (default "clamscan")
  -clamd
        Use clamd socket instead of clamscan (faster)
  -clamd-timeout duration
        In clamd mode, give up on a file clamd has not answered for after
        this long (0 = no limit) (default 5m0s)
  -socket string
        Path to clamd socket (default "/var/run/clamav/clamd.sock")
  -fdpass
        In clamd mode, open files here and pass the descriptor to clamd, so
        clamd needs no access of its own (default true; -fdpass=false sends paths)
  -concurrency int
        Number of concurrent scans (0 = auto)
  -exclude value
        File extensions to exclude (can be specified multiple times)
  -freshclam string
        Path to freshclam binary (default "freshclam")
  -fast
        Skip the virus definition freshness check and update (-update still forces one)
  -include value
        Only scan these file extensions (can be specified multiple times;
        files without an extension are then skipped)
  -max-size int
        Maximum file size to scan in MB (0 for unlimited) (default 100)
  -no-quarantine
        Report infected files without moving them to ~/infected
  -skip-hidden
        Skip hidden files and directories
  -update
        Force a virus definition update even if definitions are fresh
  -v    Enable verbose output
```

## Understanding Max File Size Settings

```bash
# Default behavior: Skip files larger than 100MB
./bin/go-clam -d /path/to/scan

# Scan larger files (10GB max)
./bin/go-clam -max-size 10000 -d /path/to/scan

# Scan all files regardless of size
./bin/go-clam -max-size 0 -d /path/to/scan
```

Notice how changing max-size can affect the number of files scanned:

- With default settings: ~65 files found
- With -max-size 10000: ~80 files found

This happens because the default setting skips files over 100MB, while the larger setting includes more files.

Choose a max-size value based on:

- System resources available (larger files need more memory)
- Scan speed requirements (larger files take longer to scan)
- The types of files you're scanning (video/image archives are often large)

**Engine limits vs. `-max-size`:** accepting a file is not the same as fully scanning it - ClamAV has its own internal caps. In clamscan mode, go-clam passes `--max-filesize`/`--max-scansize` matching your `-max-size`, so accepted files are scanned in full. In clamd mode the daemon's limits come from `clamd.conf` (`MaxFileSize`, `MaxScanSize`, `StreamMaxLength`; defaults are far below 1GB) - if you raise `-max-size` past ~25MB, go-clam prints a reminder, and you should raise the matching values in `clamd.conf` and restart clamd to actually scan large files completely.
