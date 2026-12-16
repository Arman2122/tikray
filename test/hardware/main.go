// Run from a wired LAN client against an iperf3 endpoint you control.
// The operator sets and verifies the client's route separately. No router
// credentials or administrative access are needed by the measurement tool.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"time"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	err := run(ctx, os.Args[1:], os.Stdout, func(ctx context.Context, args ...string) ([]byte, error) {
		return exec.CommandContext(ctx, "iperf3", args...).Output()
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

type client func(context.Context, ...string) ([]byte, error)

type receiver struct {
	Seconds float64  `json:"seconds"`
	BPS     *float64 `json:"bits_per_second"`
	Loss    *float64 `json:"lost_percent"`
	Jitter  *float64 `json:"jitter_ms"`
	Packets int64    `json:"packets"`
}

// Only the receiver can distinguish offered traffic from delivered traffic.
// Reject incomplete runs and never copy iperf metadata or errors into reports.
func measurement(raw []byte, seconds int, udp bool) (receiver, bool) {
	var result struct {
		Error string `json:"error"`
		End   struct {
			Received receiver `json:"sum_received"`
		} `json:"end"`
	}
	if json.Unmarshal(raw, &result) != nil || result.Error != "" {
		return receiver{}, false
	}
	r := result.End.Received
	if r.Seconds < 0.9*float64(seconds) || r.BPS == nil || *r.BPS < 0 {
		return receiver{}, false
	}
	if udp && (r.Packets <= 0 || r.Loss == nil || *r.Loss < 0 || *r.Loss > 100 || r.Jitter == nil || *r.Jitter < 0) {
		return receiver{}, false
	}
	return r, true
}

func run(ctx context.Context, args []string, w io.Writer, invoke client) error {
	fs := flag.NewFlagSet("hardware", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	mode := fs.String("mode", "", "direct, full or loopback")
	host := fs.String("server", "127.0.0.1", "iperf3 server IPv4 address")
	port := fs.Int("port", 5201, "iperf3 port")
	seconds := fs.Int("seconds", 30, "seconds per run")
	rate := fs.Int("udp-mbps", 10, "UDP target in Mbit/s")
	err := fs.Parse(args)
	if errors.Is(err, flag.ErrHelp) {
		fs.SetOutput(w)
		fs.PrintDefaults()
		return nil
	}
	addr, parseErr := netip.ParseAddr(*host)
	if err != nil || fs.NArg() != 0 || parseErr != nil || !addr.Is4() ||
		!slices.Contains([]string{"loopback", "direct", "full"}, *mode) ||
		(*mode == "loopback" && !addr.IsLoopback()) || (*mode != "loopback" && !addr.IsGlobalUnicast()) ||
		*seconds < 1 || *seconds > 300 || *rate < 1 || *rate > 1000 || *port < 1 || *port > 65535 {
		return errors.New("hardware: check mode, IPv4 address, port, seconds (1–300) and UDP rate (1–1000 Mbit/s), see -help")
	}

	var report strings.Builder
	fmt.Fprintf(&report, "### %s · %s UTC\n\n", *mode, time.Now().UTC().Format("2006-01-02 15:04"))
	if *mode == "loopback" {
		report.WriteString("Local tool check only. No router was measured.\n\n")
	} else {
		report.WriteString("Route selected by the operator. Verify the observed exit before publishing.\n\n")
	}
	fmt.Fprintf(&report, "Receiver Mbit/s, %d s per run. UDP target %d Mbit/s, 1200-byte datagrams.\n\n", *seconds, *rate)
	report.WriteString("| Test | Run 1 | Run 2 | Run 3 | Median | Worst loss | Max jitter |\n|---|---:|---:|---:|---:|---:|---:|\n")
	for _, test := range []struct {
		label string
		flags []string
	}{
		{"TCP ×1", nil},
		{"TCP ×8", []string{"-P", "8"}},
		{"UDP", []string{"-u", "-b", strconv.Itoa(*rate) + "M", "-l", "1200"}},
	} {
		for _, dir := range []string{"upload", "download"} {
			params := []string{"-4", "-J", "-c", addr.String(), "-p", strconv.Itoa(*port), "-t", strconv.Itoa(*seconds)}
			params = append(params, test.flags...)
			if dir == "download" {
				params = append(params, "-R")
			}
			udp := slices.Contains(params, "-u")
			var speeds [3]float64
			var loss, jitter float64
			fmt.Fprintf(&report, "| %s %s |", test.label, dir)
			for i := range speeds {
				timeout, cancel := context.WithTimeout(ctx, time.Duration(*seconds+15)*time.Second)
				raw, err := invoke(timeout, params...)
				cancel()
				r, ok := measurement(raw, *seconds, udp)
				if err != nil || !ok {
					return fmt.Errorf("hardware: %s %s run %d failed or missing receiver data, check iperf3 and connectivity", test.label, dir, i+1)
				}
				speeds[i] = *r.BPS / 1e6
				fmt.Fprintf(&report, " %.2f |", speeds[i])
				if udp {
					loss = max(loss, *r.Loss)
					jitter = max(jitter, *r.Jitter)
				}
			}
			slices.Sort(speeds[:])
			fmt.Fprintf(&report, " %.2f |", speeds[1])
			if udp {
				fmt.Fprintf(&report, " %.3f%% | %.2f ms |\n", loss, jitter)
			} else {
				report.WriteString(" — | — |\n")
			}
		}
	}
	if _, err := io.WriteString(w, report.String()); err != nil {
		return errors.New("hardware: cannot write report")
	}
	return nil
}
