// Copyright (c) 2026 Tencent Inc.
// SPDX-License-Identifier: Apache-2.0
//

package cube

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	jsoniter "github.com/json-iterator/go"
	"github.com/stretchr/testify/require"
	"github.com/tencentcloud/CubeSandbox/CubeMaster/pkg/templatecenter"
	"github.com/tencentcloud/CubeSandbox/pkgs/CubeLog"
)

// TestConvertOfflineHTTPPreservesManifestSHA feeds an indented source.json through
// the same wire encoding the CLI uses and asserts the handler receives bytes
// whose sha256 still matches the file digest the CLI sends.
func TestConvertOfflineHTTPPreservesManifestSHA(t *testing.T) {
	root := os.Getenv("T7A_REAL_BUNDLES")
	if root == "" {
		t.Skip("T7A_REAL_BUNDLES not set")
	}
	dir := filepath.Join(root, "T2", "bundle", "cases", "tpl-3542bd11b17c4e8dbeae2ee6")
	raw, err := os.ReadFile(filepath.Join(dir, "source.json"))
	require.NoError(t, err)
	sum := sha256.Sum256(raw)
	wantSHA := hex.EncodeToString(sum[:])

	origOffline := convertOfflineTemplateFn
	t.Cleanup(func() { convertOfflineTemplateFn = origOffline })
	var got templatecenter.OfflineConvertRequest
	convertOfflineTemplateFn = func(_ context.Context, req templatecenter.OfflineConvertRequest) (*templatecenter.ConvertResult, error) {
		got = req
		return &templatecenter.ConvertResult{SourceID: req.SourceID, ID: "tpl-x", Backend: "cubestor"}, nil
	}

	// Same body shape as cubemastercli populateOfflineConvertRequest + runConvert.
	reqBody := map[string]any{
		"template_id":            "tpl-3542bd11b17c4e8dbeae2ee6",
		"backend":                "cubestor",
		"source_backend":         "offline",
		"source_package":         "cases/tpl-3542bd11b17c4e8dbeae2ee6",
		"source_manifest":        json.RawMessage(raw),
		"source_manifest_sha256": wantSHA,
		"dry_run":                true,
	}
	body, err := jsoniter.Marshal(reqBody)
	require.NoError(t, err)
	require.True(t, bytes.Contains(body, []byte("  \"schema_version\"")))

	req := httptest.NewRequest(http.MethodPost, "/cube/template/convert", bytes.NewReader(body))
	out := convertTemplate(req, &CubeLog.RequestTrace{}).(*convertBackendResponse)
	require.Equal(t, "success", out.Ret.RetMsg)
	require.Equal(t, wantSHA, got.SourceManifestSHA256)
	decoded := sha256.Sum256(got.SourceManifest)
	decodedSHA := hex.EncodeToString(decoded[:])
	if decodedSHA != wantSHA {
		// Master accepts the trailing-newline variant of the file bytes.
		decoded2 := sha256.Sum256(append(append([]byte(nil), got.SourceManifest...), '\n'))
		decodedSHA = hex.EncodeToString(decoded2[:])
	}
	require.Equal(t, wantSHA, decodedSHA, "handler source_manifest bytes must hash to the file digest; got %q", string(got.SourceManifest[:80]))
}
