// Copyright (c) 2026 Tencent Inc.
// SPDX-License-Identifier: Apache-2.0
//

package cube

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/tencentcloud/CubeSandbox/CubeMaster/pkg/base/log"
	"github.com/tencentcloud/CubeSandbox/CubeMaster/pkg/errorcode"
	"github.com/tencentcloud/CubeSandbox/CubeMaster/pkg/service/httpservice/common"
	"github.com/tencentcloud/CubeSandbox/CubeMaster/pkg/service/sandbox/types"
	"github.com/tencentcloud/CubeSandbox/CubeMaster/pkg/templatecenter"
	"github.com/tencentcloud/CubeSandbox/pkgs/CubeLog"
)

var (
	convertTemplateFn        = templatecenter.ConvertTemplate
	convertSnapshotFn        = templatecenter.ConvertSnapshot
	convertOfflineTemplateFn = templatecenter.ConvertOfflineTemplate
	convertOfflineSnapshotFn = templatecenter.ConvertOfflineSnapshot
)

const (
	maxOfflineManifestBodyBytes = 4 << 20
	maxConvertRequestBodyBytes  = maxOfflineManifestBodyBytes + 1<<20
)

// readConvertRequestBody caps the request body while reading so an oversized
// source_manifest is rejected before the whole payload is buffered.
func readConvertRequestBody(r *http.Request) (*convertBackendRequest, error) {
	data, err := io.ReadAll(io.LimitReader(r.Body, maxConvertRequestBodyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxConvertRequestBodyBytes {
		return nil, fmt.Errorf("request body exceeds %d bytes", maxConvertRequestBodyBytes)
	}
	body := &convertBackendRequest{}
	if len(strings.TrimSpace(string(data))) == 0 {
		return body, nil
	}
	if err := json.Unmarshal(data, body); err != nil {
		return nil, err
	}
	return body, nil
}

type convertBackendRequest struct {
	TemplateID           string          `json:"template_id,omitempty"`
	SnapshotID           string          `json:"snapshot_id,omitempty"`
	Backend              string          `json:"backend,omitempty"`
	SourceBackend        string          `json:"source_backend,omitempty"`
	SourcePackage        string          `json:"source_package,omitempty"`
	SourceManifest       json.RawMessage `json:"source_manifest,omitempty"`
	SourceManifestSHA256 string          `json:"source_manifest_sha256,omitempty"`
	SourceNodeID         string          `json:"source_node_id,omitempty"`
	DryRun               bool            `json:"dry_run,omitempty"`
}

type convertBackendResponse struct {
	*types.Res
	SourceID string                             `json:"source_id,omitempty"`
	ID       string                             `json:"id,omitempty"`
	Backend  string                             `json:"backend,omitempty"`
	NodeID   string                             `json:"node_id,omitempty"`
	DryRun   bool                               `json:"dry_run,omitempty"`
	Plan     *templatecenter.OfflineConvertPlan `json:"plan,omitempty"`
}

func convertTemplateGinHandler(c *gin.Context) {
	rt := CubeLog.GetTraceInfo(c.Request.Context())
	extendWriteDeadline(c.Writer, maxConvertTimeout(templatecenter.TemplateConvertTimeout)+snapshotResponseWriteDeadlineBuffer)
	common.WriteAPI(c, convertTemplate(c.Request, rt))
}

func convertSnapshotGinHandler(c *gin.Context) {
	rt := CubeLog.GetTraceInfo(c.Request.Context())
	extendWriteDeadline(c.Writer, maxConvertTimeout(templatecenter.SnapshotOperationTimeout())+snapshotResponseWriteDeadlineBuffer)
	common.WriteAPI(c, convertSnapshot(c.Request, rt))
}

func maxConvertTimeout(base time.Duration) time.Duration {
	if offline := templatecenter.OfflineConvertTimeout(); offline > base {
		return offline
	}
	return base
}

func convertTemplate(r *http.Request, rt *CubeLog.RequestTrace) interface{} {
	body, err := readConvertRequestBody(r)
	if err != nil {
		return convertResponse(errorcode.ErrorCode_MasterParamsError, err.Error(), nil)
	}
	sourceID := strings.TrimSpace(body.TemplateID)
	if sourceID == "" {
		return convertResponse(errorcode.ErrorCode_MasterParamsError, "template_id is required", nil)
	}
	ctx := log.WithLogger(r.Context(), log.G(r.Context()).WithFields(map[string]any{
		"Action":     "ConvertTemplate",
		"TemplateID": sourceID,
		"Backend":    body.Backend,
	}))
	if isOfflineConvertRequest(body) {
		if len(body.SourceManifest) > maxOfflineManifestBodyBytes {
			return convertResponse(errorcode.ErrorCode_MasterParamsError, "source_manifest is too large", nil)
		}
		result, err := convertOfflineTemplateFn(ctx, templatecenter.OfflineConvertRequest{
			SourceID:             sourceID,
			SourceBackend:        body.SourceBackend,
			SourcePackage:        body.SourcePackage,
			SourceManifest:       body.SourceManifest,
			SourceManifestSHA256: body.SourceManifestSHA256,
			TargetBackend:        body.Backend,
			SourceNodeID:         body.SourceNodeID,
			DryRun:               body.DryRun,
		})
		if err != nil {
			return convertMappedError(rt, err, result)
		}
		return convertSuccess(rt, result)
	}
	resolved, err := resolveTemplateIdentifierFn(ctx, sourceID)
	if err != nil {
		return convertMappedError(rt, err, nil)
	}
	result, err := convertTemplateFn(ctx, resolved, body.Backend)
	if err != nil {
		return convertMappedError(rt, err, result)
	}
	return convertSuccess(rt, result)
}

func convertSnapshot(r *http.Request, rt *CubeLog.RequestTrace) interface{} {
	body, err := readConvertRequestBody(r)
	if err != nil {
		return convertResponse(errorcode.ErrorCode_MasterParamsError, err.Error(), nil)
	}
	sourceID := strings.TrimSpace(body.SnapshotID)
	if sourceID == "" {
		return convertResponse(errorcode.ErrorCode_MasterParamsError, "snapshot_id is required", nil)
	}
	ctx := log.WithLogger(r.Context(), log.G(r.Context()).WithFields(map[string]any{
		"Action":     "ConvertSnapshot",
		"SnapshotID": sourceID,
		"Backend":    body.Backend,
	}))
	if isOfflineConvertRequest(body) {
		if len(body.SourceManifest) > maxOfflineManifestBodyBytes {
			return convertResponse(errorcode.ErrorCode_MasterParamsError, "source_manifest is too large", nil)
		}
		result, err := convertOfflineSnapshotFn(ctx, templatecenter.OfflineConvertRequest{
			SourceID:             sourceID,
			SourceBackend:        body.SourceBackend,
			SourcePackage:        body.SourcePackage,
			SourceManifest:       body.SourceManifest,
			SourceManifestSHA256: body.SourceManifestSHA256,
			TargetBackend:        body.Backend,
			SourceNodeID:         body.SourceNodeID,
			DryRun:               body.DryRun,
		})
		if err != nil {
			return convertMappedError(rt, err, result)
		}
		return convertSuccess(rt, result)
	}
	result, err := convertSnapshotFn(ctx, sourceID, body.Backend)
	if err != nil {
		return convertMappedError(rt, err, result)
	}
	return convertSuccess(rt, result)
}

func convertSuccess(rt *CubeLog.RequestTrace, result *templatecenter.ConvertResult) *convertBackendResponse {
	if rt != nil {
		rt.RetCode = int64(errorcode.ErrorCode_Success)
	}
	return convertResponse(errorcode.ErrorCode_Success, "success", result)
}

func convertMappedError(rt *CubeLog.RequestTrace, err error, result *templatecenter.ConvertResult) *convertBackendResponse {
	code := errorcode.ErrorCode_MasterInternalError
	switch {
	case errors.Is(err, templatecenter.ErrTemplateNotFound),
		errors.Is(err, templatecenter.ErrSnapshotNotFound):
		code = errorcode.ErrorCode_NotFound
	case errors.Is(err, templatecenter.ErrConvertSameBackend),
		errors.Is(err, templatecenter.ErrConvertUnsupportedBackend),
		errors.Is(err, templatecenter.ErrConvertTargetBackendRequired),
		errors.Is(err, templatecenter.ErrConvertTargetBackendUnsupported),
		errors.Is(err, templatecenter.ErrInvalidAlias),
		errors.Is(err, templatecenter.ErrConvertOfflineInvalid),
		errors.Is(err, templatecenter.ErrInvalidSnapshotName):
		code = errorcode.ErrorCode_MasterParamsError
	case errors.Is(err, templatecenter.ErrConvertSourceNotReady),
		errors.Is(err, templatecenter.ErrConvertRemoteNotReady),
		errors.Is(err, templatecenter.ErrConvertNoCompatibleNode),
		errors.Is(err, templatecenter.ErrConvertAmbiguousSnapshotName),
		errors.Is(err, templatecenter.ErrConvertInProgress),
		errors.Is(err, templatecenter.ErrConvertRequestMismatch),
		errors.Is(err, templatecenter.ErrTemplateAttemptInProgress),
		errors.Is(err, templatecenter.ErrTemplateNotReady),
		errors.Is(err, templatecenter.ErrSnapshotExpired),
		errors.Is(err, templatecenter.ErrConvertOfflineConflict):
		code = errorcode.ErrorCode_Conflict
	}
	if rt != nil {
		rt.RetCode = int64(code)
	}
	return convertResponse(code, err.Error(), result)
}

func convertResponse(code errorcode.ErrorCode, msg string, result *templatecenter.ConvertResult) *convertBackendResponse {
	resp := &convertBackendResponse{
		Res: &types.Res{Ret: &types.Ret{
			RetCode: int(code),
			RetMsg:  msg,
		}},
	}
	if result != nil {
		resp.SourceID = result.SourceID
		resp.ID = result.ID
		resp.Backend = result.Backend
		resp.NodeID = result.NodeID
		resp.DryRun = result.DryRun
		resp.Plan = result.Plan
	}
	return resp
}

func isOfflineConvertRequest(body *convertBackendRequest) bool {
	return strings.EqualFold(strings.TrimSpace(body.SourceBackend), templatecenter.OfflineSourceBackend)
}
