// Copyright (c) 2026 Tencent Inc.
// SPDX-License-Identifier: Apache-2.0
//

package storage

import (
	"bufio"
	"context"
	"net"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/tencentcloud/CubeSandbox/Cubelet/pkg/telemetry"
)

func TestExtractCubestorTiming(t *testing.T) {
	stderr := []byte("noise line\n" +
		"cubestorcli: timing\n" +
		"  copy_file_range         3     12.500 ms\n" +
		"  fsync                   2      4.250 ms\n" +
		"  throttle                1     20.000 ms\n" +
		"  total                         45.000 ms\n")
	lines := extractCubestorTiming(stderr)
	require.Len(t, lines, 4)
	assert.Equal(t, []string{"fsync", "2", "4.250", "ms"}, strings.Fields(lines[1]))
	assert.Nil(t, extractCubestorTiming([]byte(`{"error":"boom"}`)))
}

func TestParseCubestorPerfSumsWorkers(t *testing.T) {
	body := "ok\nenabled 1\n" +
		"worker nvme-0\nop read\nstage local count=2 total_ns=1000000\nstage shared count=1 total_ns=50000000\n" +
		"worker nvme-1\nop read\nstage local count=3 total_ns=2000000\n" +
		"end\n"
	out, err := parseCubestorPerf(body)
	require.NoError(t, err)
	assert.Equal(t, cubestorStageStat{count: 5, totalNs: 3000000}, out["read/local"])
	assert.Equal(t, cubestorStageStat{count: 1, totalNs: 50000000}, out["read/shared"])

	off, err := parseCubestorPerf("ok\nenabled 0\nend\n")
	require.NoError(t, err)
	assert.Nil(t, off)
}

func TestObserveCubestorIOEmitsWindowSpan(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "c.ctl")
	ln, err := net.Listen("unix", sock)
	require.NoError(t, err)
	defer ln.Close()

	var perfCalls atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				line, _ := bufio.NewReader(c).ReadString('\n')
				switch strings.TrimSpace(line) {
				case "PERF ON":
					_, _ = c.Write([]byte("ok\nenabled 1\nend\n"))
				case "PERF":
					if perfCalls.Add(1) == 1 {
						_, _ = c.Write([]byte("ok\nenabled 1\nworker w\nop read\nstage local count=10 total_ns=10000000\nend\n"))
					} else {
						_, _ = c.Write([]byte("ok\nenabled 1\nworker w\nop read\nstage local count=15 total_ns=60000000\n"))
					}
				}
			}(conn)
		}
	}()

	exp := tracetest.NewInMemoryExporter()
	shutdown, err := telemetry.SetupWithExporter(keepOnShutdownExp{exp}, "cubelet-cubestor-trace-test")
	require.NoError(t, err)

	ctx, span := telemetry.Tracer().Start(context.Background(), "parent")

	finish := observeCubestorIOWith(ctx, sock, "snapshot_capture")
	finish(nil)
	span.End()
	require.NoError(t, shutdown(context.Background()))

	stopped := exp.GetSpans().Snapshots()
	var found bool
	for _, s := range stopped {
		if s.Name() != "cubelet.cubestor.io_profile" {
			continue
		}
		found = true
		attrs := map[string]int64{}
		for _, kv := range s.Attributes() {
			attrs[string(kv.Key)] = kv.Value.AsInt64()
		}
		assert.Equal(t, int64(5), attrs["cubestord.read.local.ops"])
		assert.Equal(t, int64(10000), attrs["cubestord.read.local.avg_us"])
	}
	assert.True(t, found, "expected cubelet.cubestor.io_profile span, got %d spans", len(stopped))
}

type keepOnShutdownExp struct{ *tracetest.InMemoryExporter }

func (keepOnShutdownExp) Shutdown(context.Context) error { return nil }
