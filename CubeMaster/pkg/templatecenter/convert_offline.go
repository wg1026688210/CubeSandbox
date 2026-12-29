// Copyright (c) 2026 Tencent Inc.
// SPDX-License-Identifier: Apache-2.0
//

package templatecenter

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/tencentcloud/CubeSandbox/CubeMaster/pkg/base/constants"
	"github.com/tencentcloud/CubeSandbox/CubeMaster/pkg/base/db/models"
	"github.com/tencentcloud/CubeSandbox/CubeMaster/pkg/base/log"
	"github.com/tencentcloud/CubeSandbox/CubeMaster/pkg/nodemeta"
	sandboxtypes "github.com/tencentcloud/CubeSandbox/CubeMaster/pkg/service/sandbox/types"
	imagev1 "github.com/tencentcloud/CubeSandbox/pkgs/proto/services/images/v1"
	snapshotv1 "github.com/tencentcloud/CubeSandbox/pkgs/proto/services/snapshot/v1"
	"github.com/tencentcloud/CubeSandbox/pkgs/snapshotmode"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"gorm.io/gorm"
)

const (
	// OfflineSourceBackend marks a conversion whose source is a migration
	// bundle read by Cubelet from its local offline_source_root. It is only
	// accepted by the offline entry points and never by NormalizeBackend.
	OfflineSourceBackend = "offline"

	// OfflineSourceManifestSHA256Annotation carries the sha256 of source.json
	// to Cubelet inside the existing ConvertRequest annotations map.
	OfflineSourceManifestSHA256Annotation = "_cubemigrate_source_manifest_sha256"

	offlineSourceKindTemplate = "template"
	offlineSourceKindSnapshot = "runtime_snapshot"

	defaultOfflineConvertTimeout = 2 * time.Hour
	envOfflineConvertTimeout     = "CUBEMASTER_OFFLINE_CONVERT_TIMEOUT"

	maxOfflineManifestBytes = 4 << 20
	offlineConvertLeasePad  = 30 * time.Second
)

var (
	// ErrConvertOfflineInvalid rejects an offline manifest or request that
	// fails schema/field validation (HTTP parameter error).
	ErrConvertOfflineInvalid = errors.New("offline source manifest is invalid")
	// ErrConvertOfflineConflict rejects an offline conversion that conflicts
	// with existing control-plane state (alias, artifact row, version pins).
	ErrConvertOfflineConflict = errors.New("offline conversion conflict")
)

var (
	offlineSafeIDRe      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	offlinePathSegmentRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	offlineSpecDirRe     = regexp.MustCompile(`^\d+C\d+M$`)
)

// OfflineConvertRequest is the control-plane request for converting one
// offline migration package case onto cubestor.
type OfflineConvertRequest struct {
	SourceID             string
	SourceBackend        string
	SourcePackage        string
	SourceManifest       json.RawMessage
	SourceManifestSHA256 string
	TargetBackend        string
	SourceNodeID         string
	DryRun               bool
}

// OfflineSourceManifest is the stable subset of source.json consumed by
// CubeMaster. Unknown fields are ignored.
type OfflineSourceManifest struct {
	SchemaVersion       int                    `json:"schema_version"`
	SourceID            string                 `json:"source_id"`
	SourceKind          string                 `json:"source_kind"`
	TargetKind          string                 `json:"target_kind"`
	InstanceType        string                 `json:"instance_type"`
	DisplayName         string                 `json:"display_name"`
	Alias               string                 `json:"alias"`
	Version             string                 `json:"version"`
	Status              string                 `json:"status"`
	SpecDir             string                 `json:"spec_dir"`
	Mode                string                 `json:"mode"`
	RootfsCapture       string                 `json:"rootfs_capture"`
	RootfsSizeBytes     uint64                 `json:"rootfs_size_bytes"`
	MemorySizeBytes     uint64                 `json:"memory_size_bytes"`
	RootfsArtifactID    string                 `json:"rootfs_artifact_id"`
	ComponentVersions   map[string]string      `json:"component_versions"`
	EnvdInitHash        string                 `json:"envd_init_hash"`
	RequestJSON         json.RawMessage        `json:"request_json"`
	Artifact            *OfflineSourceArtifact `json:"artifact,omitempty"`
	Replicas            []OfflineSourceReplica `json:"replicas,omitempty"`
	OriginHostFactsJSON string                 `json:"origin_host_facts_json"`
	OriginMachineType   string                 `json:"origin_machine_type"`
	OriginSandboxID     string                 `json:"origin_sandbox_id"`
	ExportUUIDs         map[string]string      `json:"export_uuids,omitempty"`
	Fsck                *OfflineSourceFsck     `json:"fsck,omitempty"`
	SourceDB            json.RawMessage        `json:"source_db,omitempty"`
}

// OfflineSourceArtifact mirrors the pre-provisioned rootfs artifact metadata
// exported with a template/snapshot. Both the contract names (sha256,
// size_bytes) and the exported DB row names (ext4_sha256, ext4_size_bytes)
// are accepted.
type OfflineSourceArtifact struct {
	ArtifactID              string `json:"artifact_id"`
	SHA256                  string `json:"sha256"`
	SizeBytes               int64  `json:"size_bytes"`
	Ext4SHA256              string `json:"ext4_sha256"`
	Ext4SizeBytes           int64  `json:"ext4_size_bytes"`
	TemplateSpecFingerprint string `json:"template_spec_fingerprint"`
	SourceImageRef          string `json:"source_image_ref"`
	SourceImageDigest       string `json:"source_image_digest"`
	WritableLayerSize       string `json:"writable_layer_size"`
	ImageConfigJSON         string `json:"image_config_json"`
	GeneratedRequestJSON    string `json:"generated_request_json"`
}

// OfflineSourceReplica is the optional exported source replica metadata.
type OfflineSourceReplica struct {
	NodeID            string `json:"node_id"`
	NodeIP            string `json:"node_ip"`
	Status            string `json:"status"`
	Phase             string `json:"phase"`
	Spec              string `json:"spec"`
	ArtifactID        string `json:"artifact_id"`
	GuestImageVersion string `json:"guest_image_version"`
	AgentVersion      string `json:"agent_version"`
	KernelVersion     string `json:"kernel_version"`
	ShimVersion       string `json:"shim_version"`
	CompatStatus      string `json:"compat_status"`
	CompatPolicy      string `json:"compat_policy"`
	CompatCheckedUnix int64  `json:"compat_checked_unix"`
}

// OfflineSourceFsck is the rootfs fsck gate record.
type OfflineSourceFsck struct {
	Rootfs        string `json:"rootfs"`
	Before        string `json:"before"`
	After         string `json:"after"`
	Lossy         bool   `json:"lossy,omitempty"`
	AcceptedLossy bool   `json:"accepted_lossy,omitempty"`
}

// OfflineConvertPlan is the dry-run summary of a validated offline import.
type OfflineConvertPlan struct {
	Action              string            `json:"action,omitempty"`
	SourceID            string            `json:"source_id,omitempty"`
	SourceKind          string            `json:"source_kind,omitempty"`
	SourcePackage       string            `json:"source_package,omitempty"`
	TargetID            string            `json:"target_id,omitempty"`
	TargetBackend       string            `json:"target_backend,omitempty"`
	NodeID              string            `json:"node_id,omitempty"`
	NodeIP              string            `json:"node_ip,omitempty"`
	InstanceType        string            `json:"instance_type,omitempty"`
	DisplayName         string            `json:"display_name,omitempty"`
	RootfsArtifactID    string            `json:"rootfs_artifact_id,omitempty"`
	SharedImageVolume   string            `json:"shared_image_volume,omitempty"`
	ComponentVersions   map[string]string `json:"component_versions,omitempty"`
	OriginHostFactsJSON string            `json:"origin_host_facts_json,omitempty"`
	OriginMachineType   string            `json:"origin_machine_type,omitempty"`
	Mode                string            `json:"mode,omitempty"`
	RootfsSizeBytes     uint64            `json:"rootfs_size_bytes,omitempty"`
	MemorySizeBytes     uint64            `json:"memory_size_bytes,omitempty"`
	RequestJSON         string            `json:"request_json,omitempty"`
}

// offlineConvertRPCError maps Cubelet gRPC validation/state errors on the
// offline path to 4xx-class Master errors instead of MasterInternalError.
func offlineConvertRPCError(err error) error {
	if err == nil {
		return nil
	}
	switch status.Code(err) {
	case codes.InvalidArgument, codes.FailedPrecondition:
		return offlineInvalid("cubelet rejected offline package: %v", err)
	case codes.AlreadyExists:
		return offlineConflict("cubelet offline conversion already in progress: %v", err)
	case codes.NotFound:
		return offlineConflict("cubelet offline source package not found: %v", err)
	}
	return err
}

// OfflineConvertTimeout bounds Cubelet's offline package conversion. It can
// be overridden with CUBEMASTER_OFFLINE_CONVERT_TIMEOUT (duration or seconds).
func OfflineConvertTimeout() time.Duration {
	raw := strings.TrimSpace(os.Getenv(envOfflineConvertTimeout))
	if raw == "" {
		return defaultOfflineConvertTimeout
	}
	if d, err := time.ParseDuration(raw); err == nil && d > 0 {
		return d
	}
	if secs, err := strconv.Atoi(raw); err == nil && secs > 0 {
		return time.Duration(secs) * time.Second
	}
	log.G(context.Background()).Warnf("offline convert: ignoring invalid %s=%q", envOfflineConvertTimeout, raw)
	return defaultOfflineConvertTimeout
}

func offlineConvertLease() time.Duration {
	return OfflineConvertTimeout() + offlineConvertLeasePad
}

func isOfflineSourceBackend(raw string) bool {
	return strings.EqualFold(strings.TrimSpace(raw), OfflineSourceBackend)
}

func offlineInvalid(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrConvertOfflineInvalid}, args...)...)
}

func offlineConflict(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrConvertOfflineConflict}, args...)...)
}

// ConvertOfflineTemplate imports one offline template case onto cubestor.
func ConvertOfflineTemplate(ctx context.Context, req OfflineConvertRequest) (*ConvertResult, error) {
	if !isReady() {
		return nil, ErrTemplateStoreNotInitialized
	}
	dst, err := validateOfflineRequestBasics(req)
	if err != nil {
		return nil, err
	}
	sourceID := strings.TrimSpace(req.SourceID)
	packageKey, err := validateOfflineSourcePackage(req.SourcePackage, sourceID)
	if err != nil {
		return nil, err
	}
	manifest, err := parseOfflineSourceManifest(req.SourceManifest, req.SourceManifestSHA256)
	if err != nil {
		return nil, err
	}
	if manifest.SourceID != sourceID {
		return nil, offlineInvalid("template_id %q does not match source_manifest.source_id %q", sourceID, manifest.SourceID)
	}
	if err := validateOfflineManifestFields(manifest, offlineSourceKindTemplate, sourceID); err != nil {
		return nil, err
	}
	componentVersions, err := offlineComponentVersions(manifest)
	if err != nil {
		return nil, err
	}
	displayName, err := offlineTemplateDisplayName(manifest)
	if err != nil {
		return nil, err
	}
	artifactID, artifactSHA, artifactSize, err := offlineArtifactManifest(manifest)
	if err != nil {
		return nil, err
	}
	if _, err := validateOfflineArtifactRow(ctx, artifactID, artifactSHA, artifactSize); err != nil {
		return nil, err
	}
	rawRequest, err := manifest.requestJSONString()
	if err != nil {
		return nil, err
	}
	newID := convertedTargetID("tpl-", sourceID, dst)
	sharedVol := cubestorSharedImageVolumeName(artifactID)
	rewritten, err := rewriteOfflineConvertRequestJSON(rawRequest, newID, dst, sharedVol, artifactID, componentVersions)
	if err != nil {
		return nil, err
	}
	var createReq sandboxtypes.CreateCubeSandboxReq
	if err := json.Unmarshal([]byte(rewritten), &createReq); err != nil {
		return nil, offlineInvalid("rewrite template request: %v", err)
	}
	volName, imgAnn, err := resolveSharedImageImportSpec(ctx, &createReq, artifactID, sharedVol)
	if err != nil {
		return nil, err
	}

	existing, err := GetDefinition(ctx, newID)
	if err != nil && !errors.Is(err, ErrTemplateNotFound) {
		return nil, err
	}
	if existing != nil && existing.Status == StatusReady {
		if existing.StorageBackend != dst ||
			!sameConvertedRequestJSON(existing.RequestJSON, rewritten) ||
			strings.TrimSpace(existing.DisplayName) != displayName {
			return nil, fmt.Errorf("%w: converted template %s", ErrConvertRequestMismatch, newID)
		}
		if req.DryRun {
			return offlineDryRunResult(
				offlinePlanTemplate("reuse", sourceID, packageKey, newID, dst, manifest, displayName, artifactID, sharedVol, componentVersions, rewritten),
				existing.OriginNodeID, "", "", "", req), nil
		}
		refreshConvertedLocalityFromDB(ctx, newID)
		return &ConvertResult{SourceID: sourceID, ID: newID, Backend: dst, NodeID: existing.OriginNodeID}, nil
	}
	lease := offlineConvertLease()
	if existing != nil && !canRetryConvertWithLease(existing.Status, existing.UpdatedAt, lease) {
		return nil, fmt.Errorf("%w: converted template %s is %s", ErrTemplateAttemptInProgress, newID, existing.Status)
	}
	if displayName != "" {
		if err := ensureOfflineTemplateAliasAvailable(ctx, newID, displayName); err != nil {
			return nil, err
		}
	}

	node, err := selectOfflineConvertNode(req.SourceNodeID, listConvertNodesFn(manifest.InstanceType))
	if err != nil {
		return nil, err
	}
	originFacts, originMT := offlineOriginForNode(ctx, node)
	replica := offlineReplicaStatus(node, manifest, &createReq, artifactID, originFacts, originMT)
	plan := offlinePlanTemplate(offlinePlanAction(existing), sourceID, packageKey, newID, dst, manifest, displayName, artifactID, sharedVol, componentVersions, rewritten)
	plan.NodeID, plan.NodeIP = node.NodeID, node.NodeIP
	plan.OriginHostFactsJSON, plan.OriginMachineType = originFacts, originMT
	if req.DryRun {
		return offlineDryRunResult(plan, node.NodeID, node.NodeIP, originFacts, originMT, req), nil
	}

	row := &models.TemplateDefinition{
		TemplateID:                newID,
		InstanceType:              manifest.InstanceType,
		Version:                   manifest.Version,
		Status:                    StatusCreating,
		Kind:                      TemplateKindTemplate,
		OriginSandboxID:           manifest.OriginSandboxID,
		OriginNodeID:              node.NodeID,
		DisplayName:               displayName,
		StorageBackend:            dst,
		RootfsSizeBytesAtSnapshot: manifest.RootfsSizeBytes,
		RootfsArtifactID:          artifactID,
		OriginHostFactsJSON:       originFacts,
		RequestJSON:               rewritten,
	}
	if err := upsertCreatingConvertedDefinitionWithLease(ctx, existing != nil, row, lease); err != nil {
		return nil, err
	}
	result := &ConvertResult{SourceID: sourceID, ID: newID, Backend: dst, NodeID: node.NodeID}
	resp, err := convertPackageFn(ctx, node.NodeIP, offlineConvertRPC(packageKey, newID, dst, volName, imgAnn, req.SourceManifestSHA256))
	if err != nil {
		err = offlineConvertRPCError(err)
		markConvertFailed(newID, row.UpdatedAt, err)
		return result, err
	}
	if resp.GetRootfsSizeBytes() > 0 && row.RootfsSizeBytesAtSnapshot == 0 {
		row.RootfsSizeBytesAtSnapshot = resp.GetRootfsSizeBytes()
	}
	if err := finishConvert(ctx, newID, row.UpdatedAt, map[string]any{
		"status":                        StatusReady,
		"last_error":                    "",
		"rootfs_size_bytes_at_snapshot": row.RootfsSizeBytesAtSnapshot,
	}, replica); err != nil {
		markConvertFailed(newID, row.UpdatedAt, err)
		return result, err
	}
	invalidateTemplateCaches(newID)
	registerConvertedLocality(newID, []ReplicaStatus{replica})
	return result, nil
}

// ConvertOfflineSnapshot imports one offline runtime_snapshot case onto
// cubestor.
func ConvertOfflineSnapshot(ctx context.Context, req OfflineConvertRequest) (*ConvertResult, error) {
	if !isReady() {
		return nil, ErrTemplateStoreNotInitialized
	}
	dst, err := validateOfflineRequestBasics(req)
	if err != nil {
		return nil, err
	}
	sourceID := strings.TrimSpace(req.SourceID)
	packageKey, err := validateOfflineSourcePackage(req.SourcePackage, sourceID)
	if err != nil {
		return nil, err
	}
	manifest, err := parseOfflineSourceManifest(req.SourceManifest, req.SourceManifestSHA256)
	if err != nil {
		return nil, err
	}
	if manifest.SourceID != sourceID {
		return nil, offlineInvalid("snapshot_id %q does not match source_manifest.source_id %q", sourceID, manifest.SourceID)
	}
	if err := validateOfflineManifestFields(manifest, offlineSourceKindSnapshot, sourceID); err != nil {
		return nil, err
	}
	componentVersions, err := offlineComponentVersions(manifest)
	if err != nil {
		return nil, err
	}
	displayName, err := offlineSnapshotDisplayName(manifest)
	if err != nil {
		return nil, err
	}
	artifactID, artifactSHA, artifactSize, err := offlineArtifactManifest(manifest)
	if err != nil {
		return nil, err
	}
	if _, err := validateOfflineArtifactRow(ctx, artifactID, artifactSHA, artifactSize); err != nil {
		return nil, err
	}
	rawRequest, err := manifest.requestJSONString()
	if err != nil {
		return nil, err
	}
	newID := convertedTargetID(snapshotIDPrefix, sourceID, dst)
	sharedVol := cubestorSharedImageVolumeName(artifactID)
	rewritten, err := rewriteOfflineConvertRequestJSON(rawRequest, newID, dst, sharedVol, artifactID, componentVersions)
	if err != nil {
		return nil, err
	}
	var createReq sandboxtypes.CreateCubeSandboxReq
	if err := json.Unmarshal([]byte(rewritten), &createReq); err != nil {
		return nil, offlineInvalid("rewrite snapshot request: %v", err)
	}
	if strings.TrimSpace(createReq.Annotations[constants.CubeAnnotationRootfsArtifactID]) == "" && artifactID != "" {
		if createReq.Annotations == nil {
			createReq.Annotations = map[string]string{}
		}
		createReq.Annotations[constants.CubeAnnotationRootfsArtifactID] = artifactID
	}
	payload, err := json.Marshal(&createReq)
	if err != nil {
		return nil, err
	}
	requestJSON := string(payload)
	volName, imgAnn, err := resolveSharedImageImportSpec(ctx, &createReq, artifactID, sharedVol)
	if err != nil {
		return nil, err
	}

	existing, err := getSnapshotRecord(ctx, newID)
	if err != nil && !errors.Is(err, ErrSnapshotNotFound) {
		return nil, err
	}
	if existing != nil && existing.Status == StatusReady {
		if existing.Backend != dst ||
			!sameConvertedRequestJSON(existing.RequestJSON, requestJSON) ||
			strings.TrimSpace(existing.DisplayName) != displayName {
			return nil, fmt.Errorf("%w: converted snapshot %s", ErrConvertRequestMismatch, newID)
		}
		if req.DryRun {
			return offlineDryRunResult(
				offlinePlanSnapshot("reuse", sourceID, packageKey, newID, dst, manifest, displayName, artifactID, sharedVol, componentVersions, requestJSON),
				existing.OriginNodeID, existing.OriginNodeIP, "", "", req), nil
		}
		refreshConvertedLocalityFromDB(ctx, newID)
		return &ConvertResult{SourceID: sourceID, ID: newID, Backend: dst, NodeID: existing.OriginNodeID}, nil
	}
	lease := offlineConvertLease()
	if existing != nil && !canRetryConvertWithLease(existing.Status, existing.UpdatedAt, lease) {
		return nil, fmt.Errorf("%w: converted snapshot %s is %s", ErrTemplateAttemptInProgress, newID, existing.Status)
	}

	node, err := selectOfflineConvertNode(req.SourceNodeID, listConvertNodesFn(manifest.InstanceType))
	if err != nil {
		return nil, err
	}
	originFacts, originMT := offlineOriginForNode(ctx, node)
	replica := offlineReplicaStatus(node, manifest, &createReq, artifactID, originFacts, originMT)
	plan := offlinePlanSnapshot(offlinePlanActionFromSnapshot(existing), sourceID, packageKey, newID, dst, manifest, displayName, artifactID, sharedVol, componentVersions, requestJSON)
	plan.NodeID, plan.NodeIP = node.NodeID, node.NodeIP
	plan.OriginHostFactsJSON, plan.OriginMachineType = originFacts, originMT
	if req.DryRun {
		return offlineDryRunResult(plan, node.NodeID, node.NodeIP, originFacts, originMT, req), nil
	}

	row := &models.SnapshotRecord{
		SnapshotID:                newID,
		RequestJSON:               requestJSON,
		OriginSandboxID:           manifest.OriginSandboxID,
		OriginNodeID:              node.NodeID,
		OriginNodeIP:              node.NodeIP,
		OriginMachineType:         originMT,
		DisplayName:               displayName,
		InstanceType:              manifest.InstanceType,
		Version:                   manifest.Version,
		Status:                    StatusCreating,
		RootfsSizeBytesAtSnapshot: manifest.RootfsSizeBytes,
		OriginHostFactsJSON:       originFacts,
		RootfsArtifactID:          artifactID,
		Backend:                   dst,
		Mode:                      snapshotmode.Full.String(),
		RootfsCapture:             "",
		RemoteStatus:              constants.RemoteStatusPending,
	}
	if err := upsertCreatingConvertedSnapshotWithLease(ctx, existing != nil, row, lease); err != nil {
		return nil, err
	}
	result := &ConvertResult{SourceID: sourceID, ID: newID, Backend: dst, NodeID: node.NodeID}
	resp, err := convertPackageFn(ctx, node.NodeIP, offlineConvertRPC(packageKey, newID, dst, volName, imgAnn, req.SourceManifestSHA256))
	if err != nil {
		err = offlineConvertRPCError(err)
		markConvertFailed(newID, row.UpdatedAt, err)
		return result, err
	}
	values := map[string]any{
		"status":        StatusReady,
		"last_error":    "",
		"remote_status": constants.RemoteStatusReady,
	}
	if resp.GetRootfsSizeBytes() > 0 && row.RootfsSizeBytesAtSnapshot == 0 {
		values["rootfs_size_bytes_at_snapshot"] = resp.GetRootfsSizeBytes()
	}
	if err := finishConvert(ctx, newID, row.UpdatedAt, values, replica); err != nil {
		markConvertFailed(newID, row.UpdatedAt, err)
		return result, err
	}
	invalidateTemplateCaches(newID)
	registerConvertedLocality(newID, []ReplicaStatus{replica})
	return result, nil
}

func validateOfflineRequestBasics(req OfflineConvertRequest) (string, error) {
	if !isOfflineSourceBackend(req.SourceBackend) {
		return "", offlineInvalid("source_backend must be %q", OfflineSourceBackend)
	}
	dst, err := requireCubestorConvertTarget(req.TargetBackend)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(req.SourceID) == "" {
		return "", offlineInvalid("source id is required")
	}
	if len(req.SourceManifest) > maxOfflineManifestBytes {
		return "", offlineInvalid("source_manifest exceeds %d bytes", maxOfflineManifestBytes)
	}
	return dst, nil
}

func validateOfflineSourcePackage(raw, sourceID string) (string, error) {
	key := strings.TrimSpace(raw)
	if key == "" {
		return "", offlineInvalid("source_package is required")
	}
	if len(key) > 512 || strings.HasPrefix(key, "/") || strings.Contains(key, "\\") || strings.ContainsRune(key, 0) {
		return "", offlineInvalid("source_package %q must be a relative path", raw)
	}
	parts := strings.Split(key, "/")
	for _, part := range parts {
		if part == "" || part == "." || part == ".." || !offlinePathSegmentRe.MatchString(part) {
			return "", offlineInvalid("source_package %q contains an unsafe path segment", raw)
		}
	}
	if !offlineSafeIDRe.MatchString(sourceID) {
		return "", offlineInvalid("source id %q is invalid", sourceID)
	}
	if parts[len(parts)-1] != sourceID {
		return "", offlineInvalid("source_package %q must end with source_id %q", raw, sourceID)
	}
	return key, nil
}

func parseOfflineSourceManifest(raw json.RawMessage, wantSHA string) (*OfflineSourceManifest, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return nil, offlineInvalid("source_manifest is required")
	}
	if err := verifyOfflineManifestSHA(raw, wantSHA); err != nil {
		return nil, err
	}
	var m OfflineSourceManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, offlineInvalid("parse source_manifest: %v", err)
	}
	if m.SchemaVersion != 1 {
		return nil, offlineInvalid("source_manifest schema_version must be 1")
	}
	if strings.TrimSpace(m.SourceID) == "" {
		return nil, offlineInvalid("source_manifest source_id is required")
	}
	if kind := strings.TrimSpace(m.SourceKind); kind == "pause_snapshot" || kind == "pause" || strings.Contains(strings.ToLower(kind), "pause") {
		return nil, offlineInvalid("pause snapshots are not supported for offline import")
	}
	return &m, nil
}

// verifyOfflineManifestSHA checks source_manifest_sha256 against the manifest
// bytes. HTTP transports may strip trailing whitespace from the JSON value, so
// the common trailing-newline variants of a source.json file are accepted.
func verifyOfflineManifestSHA(raw []byte, want string) error {
	want = strings.ToLower(strings.TrimSpace(want))
	if want == "" {
		return offlineInvalid("source_manifest_sha256 is required")
	}
	if len(want) != sha256.Size*2 {
		return offlineInvalid("source_manifest_sha256 must be a 64-character hex digest")
	}
	if _, err := hex.DecodeString(want); err != nil {
		return offlineInvalid("source_manifest_sha256 must be a hex digest")
	}
	variants := [][]byte{raw, append(append([]byte(nil), raw...), '\n'), append(append([]byte(nil), raw...), '\r', '\n')}
	for _, candidate := range variants {
		sum := sha256.Sum256(candidate)
		if hex.EncodeToString(sum[:]) == want {
			return nil
		}
	}
	return offlineInvalid("source_manifest_sha256 does not match source_manifest")
}

func validateOfflineManifestFields(m *OfflineSourceManifest, endpointKind, sourceID string) error {
	wantKind := offlineSourceKindTemplate
	wantTargetKind := "template"
	wantPrefix := "tpl-"
	if endpointKind == offlineSourceKindSnapshot {
		wantKind = offlineSourceKindSnapshot
		wantTargetKind = "snapshot"
		wantPrefix = snapshotIDPrefix
	}
	if strings.TrimSpace(m.SourceKind) != wantKind {
		return offlineInvalid("source_kind %q is not allowed by the %s endpoint (want %q)", m.SourceKind, endpointKind, wantKind)
	}
	if tk := strings.TrimSpace(m.TargetKind); tk != "" && tk != wantTargetKind {
		return offlineInvalid("target_kind %q does not match the %s endpoint (want %q)", tk, endpointKind, wantTargetKind)
	}
	if !strings.HasPrefix(sourceID, wantPrefix) || !offlineSafeIDRe.MatchString(sourceID) {
		return offlineInvalid("source id %q must start with %q for source_kind %s", sourceID, wantPrefix, wantKind)
	}
	if strings.TrimSpace(m.InstanceType) == "" {
		return offlineInvalid("instance_type is required")
	}
	if strings.TrimSpace(m.Mode) != snapshotmode.Full.String() {
		return offlineInvalid("mode must be %q, got %q", snapshotmode.Full, m.Mode)
	}
	if m.RootfsSizeBytes == 0 {
		return offlineInvalid("rootfs_size_bytes must be greater than 0")
	}
	if m.MemorySizeBytes == 0 {
		return offlineInvalid("memory_size_bytes must be greater than 0")
	}
	if m.Fsck == nil || (m.Fsck.Rootfs != "clean" && m.Fsck.Rootfs != "repaired") {
		reason := ""
		if m.Fsck != nil {
			reason = m.Fsck.Rootfs
		}
		return offlineInvalid("fsck.rootfs must be clean or repaired, got %q", reason)
	}
	if m.Fsck.Lossy && !m.Fsck.AcceptedLossy {
		return offlineInvalid("fsck rootfs repair is lossy (possible data loss) and accepted_lossy is not true; rebuild the source or re-export with --accept-lossy-repair")
	}
	if m.Fsck.AcceptedLossy && !m.Fsck.Lossy {
		return offlineInvalid("fsck accepted_lossy=true requires lossy=true")
	}
	if m.Fsck.Lossy && m.Fsck.AcceptedLossy {
		log.G(context.Background()).Warnf("offline convert %s: accepting lossy repaired rootfs (possible data loss)", sourceID)
	}
	if strings.TrimSpace(m.RootfsCapture) != "" {
		return offlineInvalid("rootfs_capture must be empty, got %q", m.RootfsCapture)
	}
	if status := strings.TrimSpace(m.Status); status != "" && !strings.EqualFold(status, StatusReady) {
		return offlineInvalid("source status must be %s, got %q", StatusReady, status)
	}
	if specDir := strings.TrimSpace(m.SpecDir); specDir != "" && !offlineSpecDirRe.MatchString(specDir) {
		return offlineInvalid("spec_dir %q is invalid", m.SpecDir)
	}
	if _, err := m.requestJSONString(); err != nil {
		return err
	}
	return nil
}

func (m *OfflineSourceManifest) requestJSONString() (string, error) {
	raw := bytes.TrimSpace(m.RequestJSON)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return "", offlineInvalid("request_json is required")
	}
	if raw[0] == '"' {
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return "", offlineInvalid("request_json must be a JSON object")
		}
		raw = []byte(strings.TrimSpace(s))
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		return "", offlineInvalid("request_json must be a JSON object")
	}
	return string(raw), nil
}

func offlineComponentVersions(m *OfflineSourceManifest) (map[string]string, error) {
	required := []string{"cube-agent", "cube-image", "cube-kernel-scf", "cube-shim"}
	out := make(map[string]string, len(required))
	for _, key := range required {
		value := strings.TrimSpace(m.ComponentVersions[key])
		if value == "" {
			return nil, offlineInvalid("component_versions.%s is required", key)
		}
		out[key] = value
	}
	if r := offlineSourceReplica(m); r != nil {
		checks := []struct {
			component, exported, want string
		}{
			{"cube-image", r.GuestImageVersion, out["cube-image"]},
			{"cube-agent", r.AgentVersion, out["cube-agent"]},
			{"cube-kernel-scf", r.KernelVersion, out["cube-kernel-scf"]},
			{"cube-shim", r.ShimVersion, out["cube-shim"]},
		}
		for _, c := range checks {
			if exported := strings.TrimSpace(c.exported); exported != "" && exported != c.want {
				return nil, offlineConflict("replica %s version %q conflicts with component_versions %q", c.component, exported, c.want)
			}
		}
	}
	return out, nil
}

func offlineSourceReplica(m *OfflineSourceManifest) *OfflineSourceReplica {
	if len(m.Replicas) == 0 {
		return nil
	}
	for i := range m.Replicas {
		if strings.EqualFold(strings.TrimSpace(m.Replicas[i].Status), ReplicaStatusReady) {
			return &m.Replicas[i]
		}
	}
	return &m.Replicas[0]
}

func offlineTemplateDisplayName(m *OfflineSourceManifest) (string, error) {
	alias := strings.TrimSpace(m.Alias)
	display := strings.TrimSpace(m.DisplayName)
	for _, candidate := range []string{alias, display} {
		if candidate == "" {
			continue
		}
		if err := validateTemplateAlias(candidate); err != nil {
			return "", fmt.Errorf("%w: %v", ErrInvalidAlias, err)
		}
	}
	if alias != "" {
		return alias, nil
	}
	return display, nil
}

func offlineSnapshotDisplayName(m *OfflineSourceManifest) (string, error) {
	display := strings.TrimSpace(m.DisplayName)
	if utf8.RuneCountInString(display) > 256 {
		return "", fmt.Errorf("%w: display_name exceeds 256 characters", ErrInvalidSnapshotName)
	}
	if err := validateSnapshotName(display); err != nil {
		return "", err
	}
	return display, nil
}

func offlineArtifactManifest(m *OfflineSourceManifest) (artifactID, sha string, size int64, err error) {
	artifactID = strings.TrimSpace(m.RootfsArtifactID)
	if m.Artifact != nil {
		a := m.Artifact
		aid := strings.TrimSpace(a.ArtifactID)
		if aid == "" {
			return "", "", 0, offlineInvalid("artifact.artifact_id is required")
		}
		if artifactID != "" && artifactID != aid {
			return "", "", 0, offlineConflict("rootfs_artifact_id %q does not match artifact.artifact_id %q", artifactID, aid)
		}
		artifactID = aid
		sha = strings.TrimSpace(a.SHA256)
		if sha == "" {
			sha = strings.TrimSpace(a.Ext4SHA256)
		}
		size = a.SizeBytes
		if size <= 0 {
			size = a.Ext4SizeBytes
		}
		if sha == "" || size <= 0 {
			return "", "", 0, offlineInvalid("artifact sha256 and size_bytes are required when artifact is present")
		}
	} else if artifactID != "" {
		return "", "", 0, offlineInvalid("artifact block with sha256 and size_bytes is required when rootfs_artifact_id is set")
	}
	if artifactID != "" && !offlineSafeIDRe.MatchString(artifactID) {
		return "", "", 0, offlineInvalid("rootfs_artifact_id %q is invalid", artifactID)
	}
	return artifactID, sha, size, nil
}

func validateOfflineArtifactRow(ctx context.Context, artifactID, manifestSHA string, manifestSize int64) (*models.RootfsArtifact, error) {
	if artifactID == "" {
		return nil, nil
	}
	var artifact models.RootfsArtifact
	err := store.db.WithContext(ctx).
		Table(constants.RootfsArtifactTableName).
		Where("artifact_id = ?", artifactID).
		First(&artifact).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, offlineConflict("rootfs artifact %s is not pre-provisioned", artifactID)
	}
	if err != nil {
		return nil, err
	}
	if artifact.Status != ArtifactStatusReady {
		return nil, offlineConflict("rootfs artifact %s is not ready (status=%s)", artifactID, artifact.Status)
	}
	if strings.TrimSpace(manifestSHA) == "" || manifestSize <= 0 {
		return nil, offlineInvalid("artifact sha256 and size_bytes are required when rootfs_artifact_id is set")
	}
	if strings.TrimSpace(artifact.Ext4SHA256) == "" || !strings.EqualFold(strings.TrimSpace(artifact.Ext4SHA256), manifestSHA) {
		return nil, offlineConflict("rootfs artifact %s sha256 does not match the manifest", artifactID)
	}
	if artifact.Ext4SizeBytes != manifestSize {
		return nil, offlineConflict("rootfs artifact %s size does not match the manifest", artifactID)
	}
	baseURL := strings.TrimSpace(effectiveArtifactDownloadBaseURL("", &artifact))
	if baseURL == "" || strings.TrimSpace(artifact.DownloadToken) == "" {
		return nil, offlineConflict("rootfs artifact %s is not downloadable (missing download endpoint or token)", artifactID)
	}
	return &artifact, nil
}

func rewriteOfflineConvertRequestJSON(raw, newID, backend, sharedImageVol, artifactID string, componentVersions map[string]string) (string, error) {
	base, err := rewriteConvertRequestJSON(raw, newID, backend, sharedImageVol, false)
	if err != nil {
		return "", err
	}
	dec := json.NewDecoder(strings.NewReader(base))
	dec.UseNumber()
	var req map[string]any
	if err := dec.Decode(&req); err != nil || req == nil {
		return "", fmt.Errorf("parse rewritten request json: %v", err)
	}
	ann := offlineJSONAnnotations(req["annotations"])
	clearOfflineArtifactDownloadAnnotations(ann)
	if artifactID != "" {
		ann[constants.CubeAnnotationRootfsArtifactID] = artifactID
		if sharedImageVol != "" {
			ann[constants.CubeAnnotationRootfsImageVolume] = sharedImageVol
		}
	} else {
		delete(ann, constants.CubeAnnotationRootfsArtifactID)
		delete(ann, constants.CubeAnnotationRootfsImageVolume)
	}
	versionAnnotations := []struct {
		component, annotation string
	}{
		{"cube-shim", constants.CubeAnnotationComponentCubeShimVersion},
		{"cube-kernel-scf", constants.CubeAnnotationComponentCubeKernelVersion},
		{"cube-image", constants.CubeAnnotationComponentCubeImageVersion},
		{"cube-agent", constants.CubeAnnotationComponentCubeAgentVersion},
	}
	for _, item := range versionAnnotations {
		want := strings.TrimSpace(componentVersions[item.component])
		existing := offlineJSONString(ann[item.annotation])
		if existing != "" {
			if existing != want {
				return "", offlineConflict("component %s annotation %q conflicts with component_versions %q", item.component, existing, want)
			}
			continue
		}
		ann[item.annotation] = want
	}
	req["annotations"] = ann

	if labels, ok := req["labels"].(map[string]any); ok && labels != nil {
		if _, exists := labels[constants.CubeAnnotationAppSnapshotTemplateID]; exists {
			labels[constants.CubeAnnotationAppSnapshotTemplateID] = newID
		}
		delete(labels, constants.CubeAnnotationAppSnapshotTemplateAlias)
		delete(labels, constants.CubeAnnotationJFSTemplateVariantID)
		delete(labels, constants.CubeAnnotationJFSTemplateVariantPolicy)
		req["labels"] = labels
	}

	containers, _ := req["containers"].([]any)
	for _, rawContainer := range containers {
		container, _ := rawContainer.(map[string]any)
		if container == nil {
			continue
		}
		image, _ := container["image"].(map[string]any)
		if image == nil {
			continue
		}
		imageAnn := offlineJSONAnnotations(image["annotations"])
		clearOfflineArtifactDownloadAnnotations(imageAnn)
		if media, _ := image["storage_media"].(string); media == imagev1.ImageStorageMediaType_ext4.String() {
			if artifactID != "" {
				imageAnn[constants.CubeAnnotationRootfsArtifactID] = artifactID
				if sharedImageVol != "" {
					imageAnn[constants.CubeAnnotationRootfsImageVolume] = sharedImageVol
				}
			} else {
				delete(imageAnn, constants.CubeAnnotationRootfsArtifactID)
			}
			if sharedImageVol == "" {
				delete(imageAnn, constants.CubeAnnotationRootfsImageVolume)
			}
		} else {
			// Rootfs artifact annotations belong to the ext4 rootfs container only.
			delete(imageAnn, constants.CubeAnnotationRootfsArtifactID)
			delete(imageAnn, constants.CubeAnnotationRootfsImageVolume)
		}
		image["annotations"] = imageAnn
	}
	out, err := json.Marshal(req)
	if err != nil {
		return "", fmt.Errorf("marshal request_json: %w", err)
	}
	return string(out), nil
}

func clearOfflineArtifactDownloadAnnotations(ann map[string]any) {
	for _, key := range []string{
		constants.CubeAnnotationRootfsArtifactURL,
		constants.CubeAnnotationRootfsArtifactToken,
		constants.CubeAnnotationRootfsArtifactDirectURL,
		constants.CubeAnnotationRootfsArtifactSHA256,
		constants.CubeAnnotationRootfsArtifactSizeBytes,
		constants.CubeAnnotationRootfsArtifactJobID,
	} {
		delete(ann, key)
	}
}

func offlineJSONAnnotations(raw any) map[string]any {
	ann, ok := raw.(map[string]any)
	if !ok || ann == nil {
		return map[string]any{}
	}
	return ann
}

func offlineJSONString(raw any) string {
	switch v := raw.(type) {
	case nil:
		return ""
	case string:
		return strings.TrimSpace(v)
	default:
		return strings.TrimSpace(fmt.Sprint(v))
	}
}

func ensureOfflineTemplateAliasAvailable(ctx context.Context, templateID, alias string) error {
	var count int64
	if err := store.db.WithContext(ctx).
		Table(constants.TemplateDefinitionTableName).
		Where("alias_key = ? AND template_id <> ?", alias, templateID).
		Count(&count).Error; err != nil {
		return err
	}
	if count > 0 {
		return offlineConflict("template alias %q is already in use", alias)
	}
	return nil
}

func selectOfflineConvertNode(sourceNodeID string, nodes []convertNode) (convertNode, error) {
	if len(nodes) == 0 {
		return convertNode{}, ErrConvertNoCompatibleNode
	}
	sourceNodeID = strings.TrimSpace(sourceNodeID)
	if sourceNodeID != "" {
		if node, ok := nodeByID(nodes, sourceNodeID); ok {
			return node, nil
		}
		return convertNode{}, fmt.Errorf("%w: source node %s is not a healthy node for this instance type", ErrConvertNoCompatibleNode, sourceNodeID)
	}
	return nodes[rand.Intn(len(nodes))], nil
}

func offlineOriginForNode(ctx context.Context, node convertNode) (string, string) {
	return originHostFactsJSON(ctx, node.NodeID), nodemeta.NodeMachineType(node.NodeID, node.NodeIP)
}

func offlineReplicaStatus(node convertNode, m *OfflineSourceManifest, createReq *sandboxtypes.CreateCubeSandboxReq, artifactID, originFacts, originMT string) ReplicaStatus {
	source := offlineSourceReplica(m)
	replica := ReplicaStatus{
		NodeID:              node.NodeID,
		NodeIP:              node.NodeIP,
		OriginHostFactsJSON: originFacts,
		OriginMachineType:   originMT,
		InstanceType:        m.InstanceType,
		Spec:                calculateRequestSpec(createReq),
		Status:              ReplicaStatusReady,
		Phase:               ReplicaPhaseReady,
		ArtifactID:          artifactID,
		GuestImageVersion:   m.ComponentVersions["cube-image"],
		AgentVersion:        m.ComponentVersions["cube-agent"],
		KernelVersion:       m.ComponentVersions["cube-kernel-scf"],
		ShimVersion:         m.ComponentVersions["cube-shim"],
	}
	if source != nil {
		if spec := strings.TrimSpace(source.Spec); spec != "" {
			replica.Spec = spec
		}
		replica.CompatStatus = source.CompatStatus
		replica.CompatPolicy = source.CompatPolicy
		replica.CompatCheckedUnix = source.CompatCheckedUnix
	}
	if strings.TrimSpace(replica.CompatStatus) == "" {
		replica.CompatStatus = evaluateCompat(replica, "", "", "")
	}
	if strings.TrimSpace(replica.CompatPolicy) == "" {
		replica.CompatPolicy = CompatPolicyStrict
	}
	return replica
}

func offlineConvertRPC(packageKey, newID, dst, volName string, imgAnn map[string]string, manifestSHA string) *snapshotv1.ConvertRequest {
	ann := make(map[string]string, len(imgAnn)+1)
	for k, v := range imgAnn {
		ann[k] = v
	}
	ann[OfflineSourceManifestSHA256Annotation] = strings.TrimSpace(manifestSHA)
	return &snapshotv1.ConvertRequest{
		SourceId:               packageKey,
		SourceBackend:          OfflineSourceBackend,
		TargetId:               newID,
		TargetBackend:          dst,
		SharedImageVolume:      volName,
		SharedImageAnnotations: ann,
	}
}

func offlinePlanAction(existing *models.TemplateDefinition) string {
	if existing == nil {
		return "create"
	}
	return "retry"
}

func offlinePlanActionFromSnapshot(existing *models.SnapshotRecord) string {
	if existing == nil {
		return "create"
	}
	return "retry"
}

func offlinePlanTemplate(action, sourceID, packageKey, newID, dst string, m *OfflineSourceManifest, displayName, artifactID, sharedVol string, componentVersions map[string]string, requestJSON string) *OfflineConvertPlan {
	return &OfflineConvertPlan{
		Action:            action,
		SourceID:          sourceID,
		SourceKind:        m.SourceKind,
		SourcePackage:     packageKey,
		TargetID:          newID,
		TargetBackend:     dst,
		InstanceType:      m.InstanceType,
		DisplayName:       displayName,
		RootfsArtifactID:  artifactID,
		SharedImageVolume: sharedVol,
		ComponentVersions: componentVersions,
		Mode:              m.Mode,
		RootfsSizeBytes:   m.RootfsSizeBytes,
		MemorySizeBytes:   m.MemorySizeBytes,
		RequestJSON:       requestJSON,
	}
}

func offlinePlanSnapshot(action, sourceID, packageKey, newID, dst string, m *OfflineSourceManifest, displayName, artifactID, sharedVol string, componentVersions map[string]string, requestJSON string) *OfflineConvertPlan {
	plan := offlinePlanTemplate(action, sourceID, packageKey, newID, dst, m, displayName, artifactID, sharedVol, componentVersions, requestJSON)
	plan.Mode = snapshotmode.Full.String()
	return plan
}

func offlineDryRunResult(plan *OfflineConvertPlan, nodeID, nodeIP, originFacts, originMT string, req OfflineConvertRequest) *ConvertResult {
	if plan != nil {
		if plan.NodeID == "" {
			plan.NodeID = nodeID
		}
		if plan.NodeIP == "" {
			plan.NodeIP = nodeIP
		}
		if plan.OriginHostFactsJSON == "" {
			plan.OriginHostFactsJSON = originFacts
		}
		if plan.OriginMachineType == "" {
			plan.OriginMachineType = originMT
		}
	}
	res := &ConvertResult{
		SourceID: strings.TrimSpace(req.SourceID),
		Backend:  plan.TargetBackend,
		NodeID:   nodeID,
		DryRun:   true,
		Plan:     plan,
	}
	if plan != nil {
		res.ID = plan.TargetID
	}
	return res
}

// refreshConvertedLocalityFromDB re-populates the template-center and
// localcache locality indexes from the persisted replica rows. A converted
// object must be schedulable without restarting CubeMaster.
func refreshConvertedLocalityFromDB(ctx context.Context, id string) {
	rows, err := ListReplicas(ctx, id)
	if err != nil {
		log.G(ctx).Warnf("convert: refresh locality for %s failed: %v", id, err)
		return
	}
	replicas := make([]ReplicaStatus, 0, len(rows))
	for i := range rows {
		replicas = append(replicas, replicaModelToStatus(rows[i]))
	}
	registerConvertedLocality(id, replicas)
}
