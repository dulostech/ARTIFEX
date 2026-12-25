package server

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// tcpPortOwner best-effort resolves the process listening on a TCP port using
// /proc/net/tcp{,6} and /proc/<pid>/fd inodes. Returns "" when the owner cannot
// be determined (permissions, namespace boundary, race).
func tcpPortOwner(port int) string {
	if port <= 0 || port > 65535 {
		return ""
	}
	inodes := listeningInodes(port)
	if len(inodes) == 0 {
		return ""
	}
	want := make(map[string]bool, len(inodes))
	for _, inode := range inodes {
		want["socket:["+inode+"]"] = true
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return ""
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		fdDir := filepath.Join("/proc", entry.Name(), "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		for _, fd := range fds {
			target, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err != nil || !want[target] {
				continue
			}
			commBytes, _ := os.ReadFile(filepath.Join("/proc", entry.Name(), "comm"))
			comm := strings.TrimSpace(string(commBytes))
			if comm == "" {
				comm = "unknown"
			}
			return fmt.Sprintf("%s (pid %d)", comm, pid)
		}
	}
	return ""
}

func listeningInodes(port int) []string {
	portHex := fmt.Sprintf("%04X", port)
	var out []string
	for _, path := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		f, err := os.Open(path)
		if err != nil {
			continue
		}
		scanner := bufio.NewScanner(f)
		first := true
		for scanner.Scan() {
			line := scanner.Text()
			if first {
				first = false
				continue
			}
			fields := strings.Fields(line)
			if len(fields) < 10 {
				continue
			}
			if strings.ToUpper(fields[3]) != "0A" {
				continue
			}
			local := fields[1]
			idx := strings.LastIndex(local, ":")
			if idx < 0 || strings.ToUpper(local[idx+1:]) != portHex {
				continue
			}
			inode := fields[9]
			if inode != "" && inode != "0" {
				out = append(out, inode)
			}
		}
		_ = f.Close()
	}
	return out
}
