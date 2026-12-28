// Copyright (c) 2026 Tencent Inc.
// SPDX-License-Identifier: Apache-2.0
//

package storage

import (
	"context"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"github.com/tencentcloud/CubeSandbox/Cubelet/pkg/log"
	"github.com/tencentcloud/CubeSandbox/Cubelet/pkg/telemetry"
	"github.com/tencentcloud/CubeSandbox/Cubelet/storage/cow"
)

func startCubestorSpan(ctx context.Context, name string, attrs ...telemetry.Attr) (context.Context, telemetry.Span) {
	attrs = append(attrs, telemetry.Str(telemetry.AttrBackend, cow.BackendCubestor))
	return telemetry.StartSpanIfTraced(ctx, name, attrs...)
}

type cubestorCLITimingCapture struct {
	lines []string
}

type cubestorCLITimingKey struct{}

const cubestorTimingHeader = "cubestorcli: timing"

func extractCubestorTiming(stderr []byte) []string {
	_, rest, ok := strings.Cut(string(stderr), cubestorTimingHeader+"\n")
	if !ok {
		return nil
	}
	var lines []string
	for _, raw := range strings.Split(rest, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || !strings.Contains(line, " ms") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 4 || len(fields) == 3 {
			lines = append(lines, line)
		}
	}
	return lines
}

func applyCubestorCLITiming(ctx context.Context, sp telemetry.Span, verb string, lines []string) {
	if len(lines) == 0 {
		return
	}
	attrs := make([]telemetry.Attr, 0, len(lines)*2)
	for _, line := range lines {
		fields := strings.Fields(line)
		name := strings.NewReplacer("/", "_", "-", "_").Replace(fields[0])
		if fields[len(fields)-1] != "ms" {
			continue
		}
		msStr := fields[len(fields)-2]
		ms, err := strconv.ParseFloat(msStr, 64)
		if err != nil {
			continue
		}
		attrs = append(attrs, telemetry.Int64("cubestor.cli."+name+".us", int64(ms*1000)))
		if len(fields) == 4 {
			if calls, err := strconv.ParseInt(fields[1], 10, 64); err == nil {
				attrs = append(attrs, telemetry.Int64("cubestor.cli."+name+".calls", calls))
			}
		}
	}
	sp.SetAttrs(attrs...)
	log.G(ctx).Infof("cubestorcli %s timing: %s", verb, strings.Join(lines, "; "))
}

func cubestorFlagValue(args []string, flag string) string {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == flag {
			return args[i+1]
		}
	}
	return ""
}

// ObserveCubestorIO emits a summary span of cubestord stage latency deltas over the closure lifetime.
func ObserveCubestorIO(ctx context.Context, phase string) func(error) {
	noop := func(error) {}
	if !trace.SpanContextFromContext(ctx).IsSampled() {
		return noop
	}
	store, err := requireCowStoreFor(cow.BackendCubestor)
	if err != nil {
		return noop
	}
	hs, ok := store.(*HybridStore)
	if !ok {
		return noop
	}
	return observeCubestorIOWith(ctx, hs.controlSocket, phase)
}

func observeCubestorIOWith(ctx context.Context, endpoint, phase string) func(error) {
	noop := func(error) {}
	if !trace.SpanContextFromContext(ctx).IsSampled() {
		return noop
	}
	if endpoint == "" {
		entries, _ := filepath.Glob("/run/cubestor/control/*.ctl")
		if len(entries) == 0 {
			return noop
		}
		endpoint = entries[0]
	}
	if _, err := queryCubestorControl(context.Background(), endpoint, "PERF ON\n"); err != nil {
		return noop
	}
	before, err := fetchCubestorPerf(endpoint)
	if err != nil {
		return noop
	}
	start := time.Now()

	var once sync.Once
	return func(opErr error) {
		once.Do(func() {
			after, err := fetchCubestorPerf(endpoint)
			if err != nil {
				return
			}
			attrs := []telemetry.Attr{
				telemetry.Str(telemetry.AttrBackend, cow.BackendCubestor),
				telemetry.Str("cubestor.io.phase", phase),
			}
			for key, a := range after {
				b := before[key]
				if a.count <= b.count {
					continue
				}
				ops := a.count - b.count
				ns := a.totalNs - b.totalNs
				name := strings.ReplaceAll(key, "/", ".")
				attrs = append(attrs,
					telemetry.Int64("cubestord."+name+".ops", int64(ops)),
					telemetry.Int64("cubestord."+name+".avg_us", int64(ns/ops/1000)),
				)
			}
			end := time.Now()
			attrs = append(attrs, telemetry.Int64("cubestor.io.window_ms", end.Sub(start).Milliseconds()))
			_, span := telemetry.Tracer().Start(ctx, "cubelet.cubestor.io_profile", trace.WithTimestamp(start))
			span.SetAttributes(attrs...)
			if opErr != nil {
				span.SetStatus(codes.Error, opErr.Error())
			}
			span.End(trace.WithTimestamp(end))
		})
	}
}

type cubestorStageStat struct {
	count   uint64
	totalNs uint64
}

func fetchCubestorPerf(endpoint string) (map[string]cubestorStageStat, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	body, err := queryCubestorControl(ctx, endpoint, "PERF\n")
	if err != nil {
		return nil, err
	}
	return parseCubestorPerf(body)
}

func queryCubestorControl(ctx context.Context, endpoint, cmd string) (string, error) {
	network := "unix"
	if !strings.HasPrefix(endpoint, "/") {
		network = "tcp"
	}
	d := net.Dialer{Timeout: 300 * time.Millisecond}
	conn, err := d.DialContext(ctx, network, endpoint)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(300 * time.Millisecond))
	if _, err := io.WriteString(conn, cmd); err != nil {
		return "", err
	}
	data, err := io.ReadAll(conn)
	if err != nil {
		return "", err
	}
	out := string(data)
	if strings.HasPrefix(out, "error ") || strings.HasPrefix(out, "error\n") {
		return "", fmt.Errorf("cubestord control: %s", strings.TrimSpace(out))
	}
	return out, nil
}

func parseCubestorPerf(body string) (map[string]cubestorStageStat, error) {
	out := map[string]cubestorStageStat{}
	enabled := false
	op := ""
	for _, line := range strings.Split(body, "\n") {
		if line == "enabled 1" {
			enabled = true
		}
		if name, ok := strings.CutPrefix(line, "op "); ok {
			op = name
		}
		rest, ok := strings.CutPrefix(line, "stage ")
		if !ok || op == "" || op == "other" {
			continue
		}
		parts := strings.Fields(rest)
		st := parts[0]
		var count, ns uint64
		for _, kv := range parts[1:] {
			k, v, ok := strings.Cut(kv, "=")
			if !ok {
				continue
			}
			n, _ := strconv.ParseUint(v, 10, 64)
			switch k {
			case "count":
				count = n
			case "total_ns":
				ns = n
			}
		}
		key := op + "/" + st
		prev := out[key]
		out[key] = cubestorStageStat{count: prev.count + count, totalNs: prev.totalNs + ns}
	}
	if !enabled {
		return nil, nil
	}
	return out, nil
}
