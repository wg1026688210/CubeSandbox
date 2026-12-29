// Copyright (c) 2026 Tencent Inc.
// SPDX-License-Identifier: Apache-2.0
//

package cube

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tencentcloud/CubeSandbox/CubeMaster/pkg/errorcode"
	"github.com/tencentcloud/CubeSandbox/CubeMaster/pkg/templatecenter"
	"github.com/tencentcloud/CubeSandbox/pkgs/CubeLog"
)

func TestConvertTemplateHTTPOfflineRouting(t *testing.T) {
	origResolve := resolveTemplateIdentifierFn
	origConvert := convertTemplateFn
	origOffline := convertOfflineTemplateFn
	t.Cleanup(func() {
		resolveTemplateIdentifierFn = origResolve
		convertTemplateFn = origConvert
		convertOfflineTemplateFn = origOffline
	})
	resolveTemplateIdentifierFn = func(context.Context, string) (string, error) {
		t.Fatal("offline request must bypass resolveTemplateIdentifier")
		return "", nil
	}
	convertTemplateFn = func(context.Context, string, string) (*templatecenter.ConvertResult, error) {
		t.Fatal("offline request must not call ConvertTemplate")
		return nil, nil
	}
	var got templatecenter.OfflineConvertRequest
	convertOfflineTemplateFn = func(_ context.Context, req templatecenter.OfflineConvertRequest) (*templatecenter.ConvertResult, error) {
		got = req
		return &templatecenter.ConvertResult{
			SourceID: req.SourceID,
			ID:       "tpl-new",
			Backend:  "cubestor",
			NodeID:   "node-1",
			DryRun:   req.DryRun,
			Plan: &templatecenter.OfflineConvertPlan{
				Action:      "create",
				TargetID:    "tpl-new",
				DisplayName: "offline-tpl",
			},
		}, nil
	}
	body := `{
		"template_id":"tpl-offline-src",
		"backend":"cubestor",
		"source_backend":"offline",
		"source_package":"cases/tpl-offline-src",
		"source_manifest":{"schema_version":1,"source_id":"tpl-offline-src"},
		"source_manifest_sha256":"abc123",
		"source_node_id":"node-1",
		"dry_run":true
	}`
	req := httptest.NewRequest(http.MethodPost, "/cube/template/convert", strings.NewReader(body))
	out := convertTemplate(req, &CubeLog.RequestTrace{}).(*convertBackendResponse)
	require.Equal(t, int(errorcode.ErrorCode_Success), out.Ret.RetCode)
	require.True(t, out.DryRun)
	require.NotNil(t, out.Plan)
	require.Equal(t, "offline-tpl", out.Plan.DisplayName)
	require.Equal(t, "tpl-new", out.ID)
	require.Equal(t, "tpl-offline-src", got.SourceID)
	require.Equal(t, "offline", got.SourceBackend)
	require.Equal(t, "cases/tpl-offline-src", got.SourcePackage)
	require.Equal(t, "abc123", got.SourceManifestSHA256)
	require.Equal(t, "node-1", got.SourceNodeID)
	require.Equal(t, "cubestor", got.TargetBackend)
	require.True(t, got.DryRun)
	require.Contains(t, string(got.SourceManifest), `"schema_version":1`)
}

func TestConvertSnapshotHTTPOfflineRouting(t *testing.T) {
	origConvert := convertSnapshotFn
	origOffline := convertOfflineSnapshotFn
	t.Cleanup(func() {
		convertSnapshotFn = origConvert
		convertOfflineSnapshotFn = origOffline
	})
	convertSnapshotFn = func(context.Context, string, string) (*templatecenter.ConvertResult, error) {
		t.Fatal("offline request must not call ConvertSnapshot")
		return nil, nil
	}
	var got templatecenter.OfflineConvertRequest
	convertOfflineSnapshotFn = func(_ context.Context, req templatecenter.OfflineConvertRequest) (*templatecenter.ConvertResult, error) {
		got = req
		return &templatecenter.ConvertResult{SourceID: req.SourceID, ID: "snap-new", Backend: "cubestor", NodeID: "node-1"}, nil
	}
	body := `{
		"snapshot_id":"snap-offline-src",
		"backend":"cubestor",
		"source_backend":"offline",
		"source_package":"cases/snap-offline-src",
		"source_manifest":{"schema_version":1,"source_id":"snap-offline-src"},
		"source_manifest_sha256":"def456",
		"source_node_id":"node-2"
	}`
	req := httptest.NewRequest(http.MethodPost, "/cube/snapshot/convert", strings.NewReader(body))
	out := convertSnapshot(req, &CubeLog.RequestTrace{}).(*convertBackendResponse)
	require.Equal(t, int(errorcode.ErrorCode_Success), out.Ret.RetCode)
	require.Equal(t, "snap-new", out.ID)
	require.Equal(t, "snap-offline-src", got.SourceID)
	require.Equal(t, "offline", got.SourceBackend)
	require.Equal(t, "cases/snap-offline-src", got.SourcePackage)
	require.Equal(t, "def456", got.SourceManifestSHA256)
	require.Equal(t, "node-2", got.SourceNodeID)
	require.False(t, got.DryRun)
}

func TestConvertHTTPRejectsOversizedBody(t *testing.T) {
	big := strings.Repeat("a", maxConvertRequestBodyBytes+1)
	body := `{"template_id":"tpl-x","backend":"cubestor","padding":"` + big + `"}`
	out := convertTemplate(httptest.NewRequest(http.MethodPost, "/cube/template/convert",
		strings.NewReader(body)), &CubeLog.RequestTrace{}).(*convertBackendResponse)
	require.Equal(t, int(errorcode.ErrorCode_MasterParamsError), out.Ret.RetCode)
	require.Contains(t, out.Ret.RetMsg, "exceeds")
	snapOut := convertSnapshot(httptest.NewRequest(http.MethodPost, "/cube/snapshot/convert",
		strings.NewReader(body)), &CubeLog.RequestTrace{}).(*convertBackendResponse)
	require.Equal(t, int(errorcode.ErrorCode_MasterParamsError), snapOut.Ret.RetCode)
	require.Contains(t, snapOut.Ret.RetMsg, "exceeds")
}

func TestConvertHTTPOfflineErrorMapping(t *testing.T) {
	origOfflineTpl := convertOfflineTemplateFn
	origOfflineSnap := convertOfflineSnapshotFn
	t.Cleanup(func() {
		convertOfflineTemplateFn = origOfflineTpl
		convertOfflineSnapshotFn = origOfflineSnap
	})
	cases := []struct {
		err  error
		want errorcode.ErrorCode
	}{
		{templatecenter.ErrConvertOfflineInvalid, errorcode.ErrorCode_MasterParamsError},
		{templatecenter.ErrInvalidSnapshotName, errorcode.ErrorCode_MasterParamsError},
		{templatecenter.ErrInvalidAlias, errorcode.ErrorCode_MasterParamsError},
		{templatecenter.ErrConvertOfflineConflict, errorcode.ErrorCode_Conflict},
		{templatecenter.ErrConvertRequestMismatch, errorcode.ErrorCode_Conflict},
	}
	for _, tc := range cases {
		convertOfflineTemplateFn = func(context.Context, templatecenter.OfflineConvertRequest) (*templatecenter.ConvertResult, error) {
			return nil, fmt.Errorf("wrap: %w", tc.err)
		}
		convertOfflineSnapshotFn = convertOfflineTemplateFn
		body := `{"template_id":"tpl-x","backend":"cubestor","source_backend":"offline","source_package":"cases/tpl-x"}`
		out := convertTemplate(httptest.NewRequest(http.MethodPost, "/cube/template/convert", strings.NewReader(body)), &CubeLog.RequestTrace{}).(*convertBackendResponse)
		require.Equal(t, int(tc.want), out.Ret.RetCode, "template err=%v", tc.err)

		snapBody := `{"snapshot_id":"snap-x","backend":"cubestor","source_backend":"offline","source_package":"cases/snap-x"}`
		snapOut := convertSnapshot(httptest.NewRequest(http.MethodPost, "/cube/snapshot/convert", strings.NewReader(snapBody)), &CubeLog.RequestTrace{}).(*convertBackendResponse)
		require.Equal(t, int(tc.want), snapOut.Ret.RetCode, "snapshot err=%v", tc.err)
	}
}
