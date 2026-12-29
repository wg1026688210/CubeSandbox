// Copyright (c) 2026 Tencent Inc.
// SPDX-License-Identifier: Apache-2.0
//

package cubebox

import (
	"encoding/json"
	"flag"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/urfave/cli"
)

func newConvertCLIContext(t *testing.T, cmd cli.Command, args []string) *cli.Context {
	t.Helper()
	set := flag.NewFlagSet("convert", flag.ContinueOnError)
	set.String("address", "", "cubemaster address")
	set.String("port", "", "cubemaster port")
	set.Duration("timeout", 0, "request timeout")
	for _, f := range cmd.Flags {
		f.Apply(set)
	}
	require.NoError(t, set.Parse(args))
	ctx := cli.NewContext(nil, set, nil)
	ctx.Command = cmd
	return ctx
}

func TestSnapshotConvertOfflineFlagsSendManifestAndSHA(t *testing.T) {
	dir := t.TempDir()
	manifest := "{\n  \"schema_version\": 1,\n  \"source_id\": \"snap-offline-src\"\n}\n"
	manifestPath := filepath.Join(dir, "source.json")
	require.NoError(t, os.WriteFile(manifestPath, []byte(manifest), 0o600))

	var gotPath string
	var gotBody []byte
	origClient := http.DefaultClient
	http.DefaultClient = &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		gotPath = req.URL.Path
		var err error
		gotBody, err = io.ReadAll(req.Body)
		require.NoError(t, err)
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader(`{"ret":{"ret_code":200,"ret_msg":"success"},"source_id":"snap-offline-src","id":"snap-new","backend":"cubestor","node_id":"node-1","dry_run":true,"plan":{"action":"create","target_id":"snap-new"}}`)),
		}, nil
	})}
	t.Cleanup(func() { http.DefaultClient = origClient })

	ctx := newConvertCLIContext(t, SnapshotConvertCommand, []string{
		"--address", "127.0.0.1", "--port", "8089",
		"--snapshot-id", "snap-offline-src",
		"--backend", "cubestor",
		"--source-backend", "offline",
		"--source-package", "cases/snap-offline-src",
		"--source-manifest", manifestPath,
		"--source-node", "node-1",
		"--dry-run",
	})
	action, ok := SnapshotConvertCommand.Action.(func(*cli.Context) error)
	require.True(t, ok)
	require.NoError(t, action(ctx))
	require.Equal(t, "/cube/snapshot/convert", gotPath)
	require.True(t, strings.Contains(string(gotBody), manifest), "wire body must carry the exact source.json bytes")

	var payload map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(gotBody, &payload))
	require.Equal(t, `"snap-offline-src"`, string(payload["snapshot_id"]))
	require.Equal(t, `"offline"`, string(payload["source_backend"]))
	require.Equal(t, `"cases/snap-offline-src"`, string(payload["source_package"]))
	require.Equal(t, `"node-1"`, string(payload["source_node_id"]))
	require.Equal(t, `true`, string(payload["dry_run"]))
	var sha string
	require.NoError(t, json.Unmarshal(payload["source_manifest_sha256"], &sha))
	require.Len(t, sha, 64)
	// source_manifest is an object carrying the file's fields; its raw bytes
	// preserve the file's internal formatting.
	require.Contains(t, string(payload["source_manifest"]), "\"schema_version\": 1")
}

func TestTemplateConvertOfflineRequiresManifestFlags(t *testing.T) {
	ctx := newConvertCLIContext(t, TemplateConvertCommand, []string{
		"--address", "127.0.0.1", "--port", "8089",
		"--template-id", "tpl-offline-src",
		"--backend", "cubestor",
		"--source-backend", "offline",
		"--source-package", "cases/tpl-offline-src",
	})
	action, ok := TemplateConvertCommand.Action.(func(*cli.Context) error)
	require.True(t, ok)
	err := action(ctx)
	require.Error(t, err)
	require.Contains(t, err.Error(), "source-manifest is required")

	ctx = newConvertCLIContext(t, TemplateConvertCommand, []string{
		"--address", "127.0.0.1", "--port", "8089",
		"--template-id", "tpl-offline-src",
		"--backend", "cubestor",
		"--source-backend", "xfs",
	})
	err = action(ctx)
	require.Error(t, err)
	require.Contains(t, err.Error(), "source-backend must be offline")
}
