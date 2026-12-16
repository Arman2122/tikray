package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestMatrix(t *testing.T) {
	var out bytes.Buffer
	calls := 0
	fake := func(ctx context.Context, args ...string) ([]byte, error) {
		calls++
		if _, ok := ctx.Deadline(); !ok {
			t.Fatal("unbounded iperf call")
		}
		if !slices.Contains(args, "-J") || !slices.Contains(args, "-4") {
			t.Fatal("expected JSON over IPv4")
		}
		if slices.Contains(args, "-u") && (!slices.Contains(args, "10M") || !slices.Contains(args, "1200")) {
			t.Fatal("UDP parameters")
		}
		return fmt.Appendf(nil, `{"start":{"ignored":"private"},"end":{"sum_sent":{"bits_per_second":999},"sum_received":{"seconds":30,"bits_per_second":%d,"lost_percent":0.125,"jitter_ms":2.5,"packets":2000}}}`, []int{3000000, 1000000, 2000000}[calls%3]), nil
	}
	if err := run(context.Background(), []string{"-server", "192.0.2.1", "-mode", "full"}, &out, fake); err != nil {
		t.Fatal(err)
	}
	report := out.String()
	if calls != 18 || strings.Count(report, "| 1.00 | 2.00 | 3.00 | 2.00 |") != 6 || !strings.Contains(report, "0.125%") || !strings.Contains(report, "2.50 ms") || strings.Contains(report, "192.0.2") || strings.Contains(report, "private") {
		t.Fatal("wrong matrix, receiver median, UDP metrics or report contains raw metadata")
	}
}

func TestNoPartialReport(t *testing.T) {
	for _, raw := range []string{
		"not JSON", `{"error":"private"}`, `{"end":{"sum_received":{"seconds":30}}}`,
		`{"end":{"sum_received":{"seconds":0.1,"bits_per_second":123}}}`,
		`{"end":{"sum_received":{"seconds":30,"bits_per_second":-1}}}`,
		`{"end":{"sum_received":{"seconds":30,"bits_per_second":500}}}`,
		`{"end":{"sum_received":{"seconds":30,"bits_per_second":500,"packets":12,"lost_percent":101,"jitter_ms":1}}}`,
	} {
		var out bytes.Buffer
		err := run(t.Context(), []string{"-server", "192.0.2.1", "-mode", "direct"}, &out, func(context.Context, ...string) ([]byte, error) { return []byte(raw), nil })
		if err == nil || out.Len() > 0 || strings.Contains(err.Error(), "private") {
			t.Fatal("invalid input must fail without reporting or echoing it")
		}
	}
}
func TestBoundedInputs(t *testing.T) {
	for _, args := range [][]string{
		{}, {"-mode", "full", "-server", "127.0.0.1"}, {"-mode", "loopback", "-server", "192.0.2.1"}, {"-mode", "direct", "-server", "invalid"},
		{"-server", "192.0.2.1", "-mode", "typo"}, {"-server", "192.0.2.1", "-mode", "full", "-seconds", "0"},
		{"-mode", "loopback", "-udp-mbps", "0"}, {"-mode", "loopback", "-port", "65536"},
	} {
		err := run(t.Context(), args, &bytes.Buffer{}, func(context.Context, ...string) ([]byte, error) {
			t.Fatal("ran with invalid settings")
			return nil, nil
		})
		if err == nil {
			t.Fatal("invalid settings accepted")
		}
	}
}
func TestCommandFailure(t *testing.T) {
	err := run(t.Context(), []string{"-mode", "loopback"}, &bytes.Buffer{}, func(context.Context, ...string) ([]byte, error) { return nil, errors.New("private") })
	if err == nil || strings.Contains(err.Error(), "private") {
		t.Fatal("do not echo iperf failure")
	}
}
