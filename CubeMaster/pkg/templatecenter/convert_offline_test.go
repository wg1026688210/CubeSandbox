// Copyright (c) 2026 Tencent Inc.
// SPDX-License-Identifier: Apache-2.0
//

package templatecenter

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/tencentcloud/CubeSandbox/CubeMaster/pkg/base/constants"
	"github.com/tencentcloud/CubeSandbox/CubeMaster/pkg/base/db/models"
	"github.com/tencentcloud/CubeSandbox/CubeMaster/pkg/base/node"
	"github.com/tencentcloud/CubeSandbox/CubeMaster/pkg/localcache"
	snapshotv1 "github.com/tencentcloud/CubeSandbox/pkgs/proto/services/snapshot/v1"
	"github.com/tencentcloud/CubeSandbox/pkgs/snapshotmode"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	offlineTestSourceID    = "tpl-offline-src"
	offlineTestSnapID      = "snap-offline-src"
	offlineTestArtifactID  = "rfs-offline-art"
	offlineTestArtifactSHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	offlineTestArtifactSz  = int64(4096)
	offlineTestPackage     = "cases/" + offlineTestSourceID
	offlineTestSnapPkg     = "cases/" + offlineTestSnapID
)

func offlineTestComponents() map[string]string {
	return map[string]string{
		"cube-agent":      "v0.7.2",
		"cube-image":      "guest-image-260820-1",
		"cube-kernel-scf": "sha256-25cd3633ca91",
		"cube-shim":       "v0.7.2",
	}
}

func offlineTestOldArtifactAnnotations() map[string]any {
	return map[string]any{
		constants.CubeAnnotationRootfsArtifactID:        "rfs-old",
		constants.CubeAnnotationRootfsArtifactURL:       "http://old/master/cube/template/artifact/download?artifact_id=rfs-old",
		constants.CubeAnnotationRootfsArtifactToken:     "old-token",
		constants.CubeAnnotationRootfsArtifactSHA256:    "old-sha",
		constants.CubeAnnotationRootfsArtifactSizeBytes: "123",
		constants.CubeAnnotationRootfsArtifactDirectURL: "https://old.example/presigned",
		constants.CubeAnnotationRootfsArtifactJobID:     "old-job",
	}
}

func offlineTestRequestJSON() map[string]any {
	containerAnn := offlineTestOldArtifactAnnotations()
	topAnn := offlineTestOldArtifactAnnotations()
	topAnn[constants.CubeAnnotationStorageBackend] = "s3"
	topAnn[constants.CubeAnnotationAppSnapshotTemplateID] = offlineTestSourceID
	topAnn[constants.CubeAnnotationAppSnapshotTemplateAlias] = "old-alias"
	topAnn[constants.CubeAnnotationJFSTemplateVariantID] = "tpl-old-hf1-x"
	topAnn[constants.CubeAnnotationJFSTemplateVariantPolicy] = "strict"
	topAnn[constants.CubeAnnotationComponentEnvdVersion] = "0.5.11"
	topAnn[constants.CubeAnnotationComponentCubeShimVersion] = "v0.7.2"
	sidecarAnn := offlineTestOldArtifactAnnotations()
	return map[string]any{
		"backend":            "s3",
		"instance_type":      "cubebox",
		"distribution_scope": []any{"old-node", "10.9.9.9"},
		"annotations":        topAnn,
		"labels": map[string]any{
			constants.CubeAnnotationAppSnapshotTemplateID:    offlineTestSourceID,
			constants.CubeAnnotationAppSnapshotTemplateAlias: "old-alias",
			constants.CubeAnnotationJFSTemplateVariantID:     "tpl-old-hf1-x",
			constants.CubeAnnotationJFSTemplateVariantPolicy: "strict",
			"X-Caller": "keep-label",
		},
		"containers": []any{
			map[string]any{"name": "sandbox", "image": map[string]any{"image": "rfs-old", "storage_media": "ext4", "annotations": containerAnn}},
			map[string]any{"name": "sidecar", "image": map[string]any{"image": "busybox:1.36", "storage_media": "docker", "annotations": sidecarAnn}},
		},
		"requestID":           "req-old",
		"extra_unknown_field": "dropped",
	}
}

func offlineTestManifest(t *testing.T, snapshot bool) map[string]any {
	t.Helper()
	sourceID := offlineTestSourceID
	sourceKind := offlineSourceKindTemplate
	targetKind := "template"
	displayName := "offline-tpl"
	alias := "offline-tpl"
	if snapshot {
		sourceID = offlineTestSnapID
		sourceKind = offlineSourceKindSnapshot
		targetKind = "snapshot"
		displayName = "offline-snap"
		alias = "offline-snap"
	}
	return map[string]any{
		"schema_version":         1,
		"source_id":              sourceID,
		"source_kind":            sourceKind,
		"target_kind":            targetKind,
		"instance_type":          "cubebox",
		"display_name":           displayName,
		"alias":                  alias,
		"version":                "v2",
		"status":                 "READY",
		"spec_dir":               "2C2000M",
		"mode":                   "full",
		"rootfs_capture":         "",
		"rootfs_size_bytes":      uint64(4096),
		"memory_size_bytes":      uint64(8192),
		"rootfs_artifact_id":     offlineTestArtifactID,
		"component_versions":     offlineTestComponents(),
		"envd_init_hash":         "",
		"request_json":           offlineTestRequestJSON(),
		"origin_host_facts_json": `{"cpuid_hash":"sha256:old","host_kernel_release":"0.0.1"}`,
		"origin_machine_type":    "old-mt",
		"origin_sandbox_id":      "sb-old",
		"replicas": []any{map[string]any{
			"node_id":             "old-node",
			"node_ip":             "10.9.9.9",
			"status":              "READY",
			"phase":               "READY",
			"spec":                "cpu=2000m,mem=2000Mi",
			"artifact_id":         offlineTestArtifactID,
			"guest_image_version": "guest-image-260820-1",
			"agent_version":       "v0.7.2",
			"kernel_version":      "sha256-25cd3633ca91",
			"shim_version":        "v0.7.2",
			"compat_status":       "OK",
			"compat_policy":       "STRICT",
		}},
		"artifact": map[string]any{
			"artifact_id":               offlineTestArtifactID,
			"sha256":                    offlineTestArtifactSHA,
			"size_bytes":                offlineTestArtifactSz,
			"template_spec_fingerprint": "fp-old",
		},
		"fsck":      map[string]any{"rootfs": "clean", "before": "rc=0", "after": "rc=0"},
		"source_db": map[string]any{},
	}
}

func offlineEncodeManifest(t *testing.T, m map[string]any) (json.RawMessage, string) {
	t.Helper()
	raw, err := json.Marshal(m)
	require.NoError(t, err)
	sum := sha256.Sum256(raw)
	return json.RawMessage(raw), hex.EncodeToString(sum[:])
}

func offlineTestReq(t *testing.T, snapshot bool, m map[string]any) OfflineConvertRequest {
	t.Helper()
	raw, sum := offlineEncodeManifest(t, m)
	sourceID := offlineTestSourceID
	pkg := offlineTestPackage
	if snapshot {
		sourceID = offlineTestSnapID
		pkg = offlineTestSnapPkg
	}
	return OfflineConvertRequest{
		SourceID:             sourceID,
		SourceBackend:        OfflineSourceBackend,
		SourcePackage:        pkg,
		SourceManifest:       raw,
		SourceManifestSHA256: sum,
		TargetBackend:        constants.SnapshotBackendCubestor,
	}
}

func seedOfflineTestArtifact(t *testing.T, artifactID, sha string, size int64) {
	t.Helper()
	require.NoError(t, store.db.Create(&models.RootfsArtifact{
		ArtifactID:           artifactID,
		Status:               ArtifactStatusReady,
		Ext4SHA256:           sha,
		Ext4SizeBytes:        size,
		MasterNodeIP:         "http://master.example:8089",
		DownloadToken:        "tok-target",
		GeneratedRequestJSON: `{"backend":"cubestor","instance_type":"cubebox"}`,
	}).Error)
}

func seedOfflineTestNode(t *testing.T) {
	t.Helper()
	facts := *intelFacts()
	localcache.SetNodeForTest(&node.Node{
		InsID:      "node-1",
		IP:         "10.0.0.1",
		Healthy:    true,
		HostFacts:  &facts,
		NodeLabels: map[string]string{constants.LabelMachineType: "intel-k66"},
	})
}

func decodeRequestJSON(t *testing.T, raw string) map[string]any {
	t.Helper()
	var out map[string]any
	require.NoError(t, json.Unmarshal([]byte(raw), &out))
	return out
}

func annotationsOf(t *testing.T, m map[string]any) map[string]any {
	t.Helper()
	ann, ok := m["annotations"].(map[string]any)
	require.True(t, ok)
	return ann
}

func TestConvertOfflineTemplateSuccess(t *testing.T) {
	setupConvertTestDB(t)
	seedOfflineTestNode(t)
	ctx := context.Background()
	seedOfflineTestArtifact(t, offlineTestArtifactID, offlineTestArtifactSHA, offlineTestArtifactSz)

	var gotReq *snapshotv1.ConvertRequest
	stubConvertSeams(t, []convertNode{{NodeID: "node-1", NodeIP: "10.0.0.1"}},
		func(_ context.Context, nodeIP string, req *snapshotv1.ConvertRequest) (*snapshotv1.ConvertResponse, error) {
			require.Equal(t, "10.0.0.1", nodeIP)
			gotReq = req
			return &snapshotv1.ConvertResponse{RootfsSizeBytes: 4096}, nil
		})

	m := offlineTestManifest(t, false)
	req := offlineTestReq(t, false, m)
	res, err := ConvertOfflineTemplate(ctx, req)
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Equal(t, offlineTestSourceID, res.SourceID)
	wantID := convertedTargetID("tpl-", offlineTestSourceID, constants.SnapshotBackendCubestor)
	require.Equal(t, wantID, res.ID)
	require.Equal(t, constants.SnapshotBackendCubestor, res.Backend)
	require.Equal(t, "node-1", res.NodeID)
	require.False(t, res.DryRun)

	require.NotNil(t, gotReq)
	require.Equal(t, offlineTestPackage, gotReq.GetSourceId())
	require.Equal(t, OfflineSourceBackend, gotReq.GetSourceBackend())
	require.Equal(t, wantID, gotReq.GetTargetId())
	require.Equal(t, constants.SnapshotBackendCubestor, gotReq.GetTargetBackend())
	require.Equal(t, "img-"+offlineTestArtifactID, gotReq.GetSharedImageVolume())
	rpcAnn := gotReq.GetSharedImageAnnotations()
	require.Contains(t, rpcAnn[constants.CubeAnnotationRootfsArtifactURL], "artifact_id="+offlineTestArtifactID)
	require.Equal(t, "tok-target", rpcAnn[constants.CubeAnnotationRootfsArtifactToken])
	require.Equal(t, offlineTestArtifactSHA, rpcAnn[constants.CubeAnnotationRootfsArtifactSHA256])
	require.Equal(t, "4096", rpcAnn[constants.CubeAnnotationRootfsArtifactSizeBytes])
	require.Equal(t, req.SourceManifestSHA256, rpcAnn[OfflineSourceManifestSHA256Annotation])
	require.NotContains(t, rpcAnn, constants.CubeAnnotationRootfsArtifactDirectURL)

	def, err := GetDefinition(ctx, wantID)
	require.NoError(t, err)
	require.Equal(t, StatusReady, def.Status)
	require.Equal(t, TemplateKindTemplate, def.Kind)
	require.Equal(t, constants.SnapshotBackendCubestor, def.StorageBackend)
	require.Equal(t, "offline-tpl", def.DisplayName)
	require.Equal(t, "node-1", def.OriginNodeID)
	require.Equal(t, "sb-old", def.OriginSandboxID)
	require.Equal(t, offlineTestArtifactID, def.RootfsArtifactID)
	require.Equal(t, uint64(4096), def.RootfsSizeBytesAtSnapshot)
	require.Contains(t, def.OriginHostFactsJSON, `"cpuid_hash":"sha256:intel"`)
	require.Contains(t, def.OriginHostFactsJSON, `"host_kernel_release":"5.15.0"`)
	require.NotContains(t, def.OriginHostFactsJSON, "sha256:old")

	body := decodeRequestJSON(t, def.RequestJSON)
	require.Equal(t, constants.SnapshotBackendCubestor, body["backend"])
	require.NotContains(t, body, "distribution_scope")
	ann := annotationsOf(t, body)
	require.Equal(t, constants.SnapshotBackendCubestor, ann[constants.CubeAnnotationStorageBackend])
	require.Equal(t, wantID, ann[constants.CubeAnnotationAppSnapshotTemplateID])
	require.NotContains(t, ann, constants.CubeAnnotationAppSnapshotTemplateAlias)
	require.NotContains(t, ann, constants.CubeAnnotationJFSTemplateVariantID)
	require.NotContains(t, ann, constants.CubeAnnotationJFSTemplateVariantPolicy)
	require.Equal(t, offlineTestArtifactID, ann[constants.CubeAnnotationRootfsArtifactID])
	require.Equal(t, "img-"+offlineTestArtifactID, ann[constants.CubeAnnotationRootfsImageVolume])
	for _, key := range []string{
		constants.CubeAnnotationRootfsArtifactURL,
		constants.CubeAnnotationRootfsArtifactToken,
		constants.CubeAnnotationRootfsArtifactSHA256,
		constants.CubeAnnotationRootfsArtifactSizeBytes,
		constants.CubeAnnotationRootfsArtifactDirectURL,
		constants.CubeAnnotationRootfsArtifactJobID,
	} {
		require.NotContains(t, ann, key, "stale annotation %s must be cleared", key)
	}
	require.Equal(t, "v0.7.2", ann[constants.CubeAnnotationComponentCubeAgentVersion])
	require.Equal(t, "guest-image-260820-1", ann[constants.CubeAnnotationComponentCubeImageVersion])
	require.Equal(t, "sha256-25cd3633ca91", ann[constants.CubeAnnotationComponentCubeKernelVersion])
	require.Equal(t, "v0.7.2", ann[constants.CubeAnnotationComponentCubeShimVersion])
	require.Equal(t, "0.5.11", ann[constants.CubeAnnotationComponentEnvdVersion])
	labels, ok := body["labels"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, wantID, labels[constants.CubeAnnotationAppSnapshotTemplateID])
	require.NotContains(t, labels, constants.CubeAnnotationAppSnapshotTemplateAlias)
	require.NotContains(t, labels, constants.CubeAnnotationJFSTemplateVariantID)
	require.NotContains(t, labels, constants.CubeAnnotationJFSTemplateVariantPolicy)
	require.Equal(t, "keep-label", labels["X-Caller"])

	containers := body["containers"].([]any)
	imageAnn := containers[0].(map[string]any)["image"].(map[string]any)["annotations"].(map[string]any)
	require.Equal(t, offlineTestArtifactID, imageAnn[constants.CubeAnnotationRootfsArtifactID])
	require.Equal(t, "img-"+offlineTestArtifactID, imageAnn[constants.CubeAnnotationRootfsImageVolume])
	for _, key := range []string{
		constants.CubeAnnotationRootfsArtifactURL,
		constants.CubeAnnotationRootfsArtifactToken,
		constants.CubeAnnotationRootfsArtifactSHA256,
		constants.CubeAnnotationRootfsArtifactSizeBytes,
		constants.CubeAnnotationRootfsArtifactDirectURL,
		constants.CubeAnnotationRootfsArtifactJobID,
	} {
		require.NotContains(t, imageAnn, key)
	}

	sidecarAnn := containers[1].(map[string]any)["image"].(map[string]any)["annotations"].(map[string]any)
	for _, key := range []string{
		constants.CubeAnnotationRootfsArtifactURL,
		constants.CubeAnnotationRootfsArtifactToken,
		constants.CubeAnnotationRootfsArtifactSHA256,
		constants.CubeAnnotationRootfsArtifactSizeBytes,
		constants.CubeAnnotationRootfsArtifactDirectURL,
	} {
		require.NotContains(t, sidecarAnn, key)
	}
	require.NotContains(t, sidecarAnn, constants.CubeAnnotationRootfsArtifactID)

	replicas, err := ListReplicas(ctx, wantID)
	require.NoError(t, err)
	require.Len(t, replicas, 1)
	replica := replicas[0]
	require.Equal(t, "node-1", replica.NodeID)
	require.Equal(t, "10.0.0.1", replica.NodeIP)
	require.Equal(t, ReplicaStatusReady, replica.Status)
	require.Equal(t, ReplicaPhaseReady, replica.Phase)
	require.Equal(t, offlineTestArtifactID, replica.ArtifactID)
	require.Equal(t, "guest-image-260820-1", replica.GuestImageVersion)
	require.Equal(t, "v0.7.2", replica.AgentVersion)
	require.Equal(t, "sha256-25cd3633ca91", replica.KernelVersion)
	require.Equal(t, "v0.7.2", replica.ShimVersion)
	require.Equal(t, CompatStatusOK, replica.CompatStatus)
	require.Equal(t, CompatPolicyStrict, replica.CompatPolicy)
	require.Equal(t, "cpu=2000m,mem=2000Mi", replica.Spec)
	require.Contains(t, replica.OriginHostFactsJSON, "sha256:intel")
	require.Equal(t, "intel-k66", replica.OriginMachineType)

	artifact, err := getRootfsArtifactByID(ctx, offlineTestArtifactID)
	require.NoError(t, err)
	shared, instType := sharedImageCleanupInfo(artifact.GeneratedRequestJSON)
	require.True(t, shared)
	require.Equal(t, "cubebox", instType)
	var placements []models.ArtifactNodePlacement
	require.NoError(t, store.db.Where("artifact_id = ?", offlineTestArtifactID).Find(&placements).Error)
	require.NotEmpty(t, placements)

	require.NotNil(t, localcache.GetImageStateByNode(wantID, "node-1"), "converted template locality must be registered")
	cached, ok := getCachedTemplateLocality(wantID)
	require.True(t, ok)
	require.Len(t, cached, 1)
	require.Equal(t, "node-1", cached[0].NodeID)
}

func TestConvertOfflineSnapshotSuccess(t *testing.T) {
	setupConvertTestDB(t)
	seedOfflineTestNode(t)
	ctx := context.Background()
	seedOfflineTestArtifact(t, offlineTestArtifactID, offlineTestArtifactSHA, offlineTestArtifactSz)

	var gotReq *snapshotv1.ConvertRequest
	stubConvertSeams(t, []convertNode{{NodeID: "node-1", NodeIP: "10.0.0.1"}},
		func(_ context.Context, _ string, req *snapshotv1.ConvertRequest) (*snapshotv1.ConvertResponse, error) {
			gotReq = req
			return &snapshotv1.ConvertResponse{RootfsSizeBytes: 4096}, nil
		})

	req := offlineTestReq(t, true, offlineTestManifest(t, true))
	res, err := ConvertOfflineSnapshot(ctx, req)
	require.NoError(t, err)
	wantID := convertedTargetID(snapshotIDPrefix, offlineTestSnapID, constants.SnapshotBackendCubestor)
	require.Equal(t, wantID, res.ID)
	require.Equal(t, offlineTestSnapID, res.SourceID)
	require.Equal(t, "node-1", res.NodeID)
	require.NotNil(t, gotReq)
	require.Equal(t, offlineTestSnapPkg, gotReq.GetSourceId())
	require.Equal(t, OfflineSourceBackend, gotReq.GetSourceBackend())
	require.Equal(t, req.SourceManifestSHA256, gotReq.GetSharedImageAnnotations()[OfflineSourceManifestSHA256Annotation])

	rec, err := getSnapshotRecord(ctx, wantID)
	require.NoError(t, err)
	require.Equal(t, StatusReady, rec.Status)
	require.Equal(t, constants.RemoteStatusReady, rec.RemoteStatus)
	require.Equal(t, constants.SnapshotBackendCubestor, rec.Backend)
	require.Equal(t, "offline-snap", rec.DisplayName)
	require.Equal(t, snapshotmode.Full.String(), rec.Mode)
	require.Empty(t, rec.RootfsCapture)
	require.Nil(t, rec.ExpiresAt)
	require.Equal(t, "sb-old", rec.OriginSandboxID)
	require.Equal(t, "node-1", rec.OriginNodeID)
	require.Equal(t, "10.0.0.1", rec.OriginNodeIP)
	require.Equal(t, "intel-k66", rec.OriginMachineType)
	require.Contains(t, rec.OriginHostFactsJSON, "sha256:intel")
	require.NotContains(t, rec.OriginHostFactsJSON, "sha256:old")
	require.Equal(t, offlineTestArtifactID, rec.RootfsArtifactID)
	require.Equal(t, uint64(4096), rec.RootfsSizeBytesAtSnapshot)

	body := decodeRequestJSON(t, rec.RequestJSON)
	ann := annotationsOf(t, body)
	require.Equal(t, constants.SnapshotBackendCubestor, body["backend"])
	require.Equal(t, wantID, ann[constants.CubeAnnotationAppSnapshotTemplateID])
	require.Equal(t, offlineTestArtifactID, ann[constants.CubeAnnotationRootfsArtifactID])
	require.Equal(t, "img-"+offlineTestArtifactID, ann[constants.CubeAnnotationRootfsImageVolume])
	require.NotContains(t, ann, constants.CubeAnnotationRootfsArtifactURL)
	require.NotContains(t, ann, constants.CubeAnnotationRootfsArtifactToken)
	require.Equal(t, "v0.7.2", ann[constants.CubeAnnotationComponentCubeShimVersion])
	snapLabels, ok := body["labels"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, wantID, snapLabels[constants.CubeAnnotationAppSnapshotTemplateID])
	require.NotContains(t, snapLabels, constants.CubeAnnotationAppSnapshotTemplateAlias)
	require.NotContains(t, snapLabels, constants.CubeAnnotationJFSTemplateVariantID)
	require.Equal(t, "keep-label", snapLabels["X-Caller"])
	require.NotContains(t, body, "distribution_scope")
	require.NotContains(t, body, "extra_unknown_field")

	replicas, err := ListReplicas(ctx, wantID)
	require.NoError(t, err)
	require.Len(t, replicas, 1)
	require.Equal(t, offlineTestArtifactID, replicas[0].ArtifactID)
	require.Equal(t, rec.RootfsArtifactID, replicas[0].ArtifactID)
	require.Equal(t, "node-1", replicas[0].NodeID)
	require.Equal(t, "v0.7.2", replicas[0].AgentVersion)
	require.NotNil(t, localcache.GetImageStateByNode(wantID, "node-1"), "converted snapshot locality must be registered")
	cached, ok := getCachedTemplateLocality(wantID)
	require.True(t, ok)
	require.Len(t, cached, 1)
}

func TestConvertOfflineDryRunDoesNotWriteOrCallCubelet(t *testing.T) {
	setupConvertTestDB(t)
	seedOfflineTestNode(t)
	ctx := context.Background()
	seedOfflineTestArtifact(t, offlineTestArtifactID, offlineTestArtifactSHA, offlineTestArtifactSz)

	called := false
	stubConvertSeams(t, []convertNode{{NodeID: "node-1", NodeIP: "10.0.0.1"}},
		func(context.Context, string, *snapshotv1.ConvertRequest) (*snapshotv1.ConvertResponse, error) {
			called = true
			return nil, errors.New("cubelet must not be called during dry run")
		})
	req := offlineTestReq(t, false, offlineTestManifest(t, false))
	req.DryRun = true
	res, err := ConvertOfflineTemplate(ctx, req)
	require.NoError(t, err)
	require.True(t, res.DryRun)
	require.False(t, called)
	require.NotNil(t, res.Plan)
	require.Equal(t, "create", res.Plan.Action)
	require.Equal(t, convertedTargetID("tpl-", offlineTestSourceID, constants.SnapshotBackendCubestor), res.Plan.TargetID)
	require.Equal(t, "node-1", res.Plan.NodeID)
	require.Equal(t, "offline-tpl", res.Plan.DisplayName)
	require.Equal(t, "img-"+offlineTestArtifactID, res.Plan.SharedImageVolume)
	require.Contains(t, res.Plan.RequestJSON, constants.CubeAnnotationComponentCubeShimVersion)
	_, err = GetDefinition(ctx, res.ID)
	require.ErrorIs(t, err, ErrTemplateNotFound)

	snapReq := offlineTestReq(t, true, offlineTestManifest(t, true))
	snapReq.DryRun = true
	snapRes, err := ConvertOfflineSnapshot(ctx, snapReq)
	require.NoError(t, err)
	require.True(t, snapRes.DryRun)
	require.False(t, called)
	require.NotNil(t, snapRes.Plan)
	require.Equal(t, "offline-snap", snapRes.Plan.DisplayName)
	_, err = getSnapshotRecord(ctx, snapRes.ID)
	require.ErrorIs(t, err, ErrSnapshotNotFound)
}

func TestConvertOfflineMapsCubeletValidationErrors(t *testing.T) {
	setupConvertTestDB(t)
	seedOfflineTestNode(t)
	ctx := context.Background()
	seedOfflineTestArtifact(t, offlineTestArtifactID, offlineTestArtifactSHA, offlineTestArtifactSz)
	stubConvertSeams(t, []convertNode{{NodeID: "node-1", NodeIP: "10.0.0.1"}},
		func(context.Context, string, *snapshotv1.ConvertRequest) (*snapshotv1.ConvertResponse, error) {
			return nil, status.Error(codes.FailedPrecondition, "offline source fsck.rootfs is not clean or repaired")
		})

	req := offlineTestReq(t, false, offlineTestManifest(t, false))
	_, err := ConvertOfflineTemplate(ctx, req)
	require.ErrorIs(t, err, ErrConvertOfflineInvalid)
	require.Contains(t, err.Error(), "cubelet rejected offline package")
}

func TestConvertOfflineManifestValidationFailures(t *testing.T) {
	setupConvertTestDB(t)
	seedOfflineTestNode(t)
	ctx := context.Background()
	seedOfflineTestArtifact(t, offlineTestArtifactID, offlineTestArtifactSHA, offlineTestArtifactSz)
	stubConvertSeams(t, []convertNode{{NodeID: "node-1", NodeIP: "10.0.0.1"}},
		func(context.Context, string, *snapshotv1.ConvertRequest) (*snapshotv1.ConvertResponse, error) {
			return &snapshotv1.ConvertResponse{RootfsSizeBytes: 4096}, nil
		})

	cases := []struct {
		name     string
		snapshot bool
		mutate   func(t *testing.T, m map[string]any, req *OfflineConvertRequest)
		want     error
	}{
		{name: "schema version", mutate: func(_ *testing.T, m map[string]any, _ *OfflineConvertRequest) { m["schema_version"] = 2 }, want: ErrConvertOfflineInvalid},
		{name: "wrong source kind on template", mutate: func(_ *testing.T, m map[string]any, _ *OfflineConvertRequest) { m["source_kind"] = "runtime_snapshot" }, want: ErrConvertOfflineInvalid},
		{name: "wrong source kind on snapshot", snapshot: true, mutate: func(_ *testing.T, m map[string]any, _ *OfflineConvertRequest) { m["source_kind"] = "template" }, want: ErrConvertOfflineInvalid},
		{name: "pause snapshot", mutate: func(_ *testing.T, m map[string]any, _ *OfflineConvertRequest) { m["source_kind"] = "pause_snapshot" }, want: ErrConvertOfflineInvalid},
		{name: "target kind mismatch", mutate: func(_ *testing.T, m map[string]any, _ *OfflineConvertRequest) { m["target_kind"] = "snapshot" }, want: ErrConvertOfflineInvalid},
		{name: "mode fs-only", mutate: func(_ *testing.T, m map[string]any, _ *OfflineConvertRequest) { m["mode"] = "fs-only" }, want: ErrConvertOfflineInvalid},
		{name: "mode empty", mutate: func(_ *testing.T, m map[string]any, _ *OfflineConvertRequest) { m["mode"] = "" }, want: ErrConvertOfflineInvalid},
		{name: "rootfs size zero", mutate: func(_ *testing.T, m map[string]any, _ *OfflineConvertRequest) { m["rootfs_size_bytes"] = 0 }, want: ErrConvertOfflineInvalid},
		{name: "memory size zero", mutate: func(_ *testing.T, m map[string]any, _ *OfflineConvertRequest) { m["memory_size_bytes"] = 0 }, want: ErrConvertOfflineInvalid},
		{name: "fsck missing", mutate: func(_ *testing.T, m map[string]any, _ *OfflineConvertRequest) { delete(m, "fsck") }, want: ErrConvertOfflineInvalid},
		{name: "fsck quarantined", mutate: func(_ *testing.T, m map[string]any, _ *OfflineConvertRequest) {
			m["fsck"] = map[string]any{"rootfs": "quarantined"}
		}, want: ErrConvertOfflineInvalid},
		{name: "fsck failed", mutate: func(_ *testing.T, m map[string]any, _ *OfflineConvertRequest) {
			m["fsck"] = map[string]any{"rootfs": "failed"}
		}, want: ErrConvertOfflineInvalid},
		{name: "repaired is accepted", mutate: func(_ *testing.T, m map[string]any, _ *OfflineConvertRequest) {
			m["fsck"] = map[string]any{"rootfs": "repaired"}
		}},
		{name: "fsck lossy not accepted", mutate: func(_ *testing.T, m map[string]any, _ *OfflineConvertRequest) {
			m["fsck"] = map[string]any{"rootfs": "repaired", "lossy": true}
		}, want: ErrConvertOfflineInvalid},
		{name: "fsck lossy accepted", mutate: func(_ *testing.T, m map[string]any, _ *OfflineConvertRequest) {
			m["fsck"] = map[string]any{"rootfs": "repaired", "lossy": true, "accepted_lossy": true}
		}},
		{name: "artifact block missing with artifact id", mutate: func(_ *testing.T, m map[string]any, _ *OfflineConvertRequest) {
			delete(m, "artifact")
		}, want: ErrConvertOfflineInvalid},
		{name: "bad template alias", mutate: func(_ *testing.T, m map[string]any, _ *OfflineConvertRequest) { m["alias"] = "Bad_Alias" }, want: ErrInvalidAlias},
		{name: "template alias prefix", mutate: func(_ *testing.T, m map[string]any, _ *OfflineConvertRequest) {
			m["display_name"] = "tpl-x"
			m["alias"] = "tpl-x"
		}, want: ErrInvalidAlias},
		{name: "snapshot display name prefix", snapshot: true, mutate: func(_ *testing.T, m map[string]any, _ *OfflineConvertRequest) { m["display_name"] = "tpl-x" }, want: ErrInvalidSnapshotName},
		{name: "snapshot display name too long", snapshot: true, mutate: func(_ *testing.T, m map[string]any, _ *OfflineConvertRequest) {
			m["display_name"] = strings.Repeat("a", 257)
		}, want: ErrInvalidSnapshotName},
		{name: "component missing", mutate: func(_ *testing.T, m map[string]any, _ *OfflineConvertRequest) {
			delete(m["component_versions"].(map[string]string), "cube-shim")
		}, want: ErrConvertOfflineInvalid},
		{name: "component empty", mutate: func(_ *testing.T, m map[string]any, _ *OfflineConvertRequest) {
			m["component_versions"].(map[string]string)["cube-agent"] = " "
		}, want: ErrConvertOfflineInvalid},
		{name: "component conflict with request", mutate: func(_ *testing.T, m map[string]any, _ *OfflineConvertRequest) {
			m["request_json"].(map[string]any)["annotations"].(map[string]any)[constants.CubeAnnotationComponentCubeAgentVersion] = "v9.9.9"
		}, want: ErrConvertOfflineConflict},
		{name: "replica component conflict", mutate: func(_ *testing.T, m map[string]any, _ *OfflineConvertRequest) {
			m["replicas"].([]any)[0].(map[string]any)["agent_version"] = "v9.9.9"
		}, want: ErrConvertOfflineConflict},
		{name: "request json invalid", mutate: func(_ *testing.T, m map[string]any, _ *OfflineConvertRequest) { m["request_json"] = "not-json" }, want: ErrConvertOfflineInvalid},
		{name: "request json array", mutate: func(_ *testing.T, m map[string]any, _ *OfflineConvertRequest) { m["request_json"] = []any{1} }, want: ErrConvertOfflineInvalid},
		{name: "rootfs capture set", mutate: func(_ *testing.T, m map[string]any, _ *OfflineConvertRequest) { m["rootfs_capture"] = "vm_paused" }, want: ErrConvertOfflineInvalid},
		{name: "status not ready", mutate: func(_ *testing.T, m map[string]any, _ *OfflineConvertRequest) { m["status"] = "FAILED" }, want: ErrConvertOfflineInvalid},
		{name: "sha mismatch", mutate: func(_ *testing.T, _ map[string]any, req *OfflineConvertRequest) {
			req.SourceManifestSHA256 = strings.Repeat("0", 64)
		}, want: ErrConvertOfflineInvalid},
		{name: "sha missing", mutate: func(_ *testing.T, _ map[string]any, req *OfflineConvertRequest) { req.SourceManifestSHA256 = "" }, want: ErrConvertOfflineInvalid},
		{name: "source package absolute", mutate: func(_ *testing.T, _ map[string]any, req *OfflineConvertRequest) {
			req.SourcePackage = "/abs/" + offlineTestSourceID
		}, want: ErrConvertOfflineInvalid},
		{name: "source package traversal", mutate: func(_ *testing.T, _ map[string]any, req *OfflineConvertRequest) {
			req.SourcePackage = "../" + offlineTestSourceID
		}, want: ErrConvertOfflineInvalid},
		{name: "source package basename", mutate: func(_ *testing.T, _ map[string]any, req *OfflineConvertRequest) {
			req.SourcePackage = "cases/other"
		}, want: ErrConvertOfflineInvalid},
		{name: "source id mismatch", mutate: func(_ *testing.T, _ map[string]any, req *OfflineConvertRequest) {
			req.SourceID = "tpl-different"
		}, want: ErrConvertOfflineInvalid},
		{name: "source id wrong prefix", mutate: func(_ *testing.T, m map[string]any, req *OfflineConvertRequest) {
			m["source_id"] = "snap-offline-src"
			req.SourceID = "snap-offline-src"
			req.SourcePackage = "cases/snap-offline-src"
		}, want: ErrConvertOfflineInvalid},
		{name: "artifact id mismatch", mutate: func(_ *testing.T, m map[string]any, _ *OfflineConvertRequest) {
			m["artifact"].(map[string]any)["artifact_id"] = "rfs-other"
		}, want: ErrConvertOfflineConflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := offlineTestManifest(t, tc.snapshot)
			req := offlineTestReq(t, tc.snapshot, m)
			oldRaw := string(req.SourceManifest)
			oldSHA := req.SourceManifestSHA256
			if tc.mutate != nil {
				tc.mutate(t, m, &req)
			}
			// Re-encode manifest mutations while preserving explicit sha overrides.
			raw, sum := offlineEncodeManifest(t, m)
			if string(raw) != oldRaw {
				req.SourceManifest = raw
				if req.SourceManifestSHA256 == oldSHA {
					req.SourceManifestSHA256 = sum
				}
			}
			var err error
			if tc.snapshot {
				_, err = ConvertOfflineSnapshot(ctx, req)
			} else {
				_, err = ConvertOfflineTemplate(ctx, req)
			}
			if tc.want == nil {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			require.True(t, errors.Is(err, tc.want), "got %v want %v", err, tc.want)
		})
	}
}

func TestConvertOfflineArtifactAndNodeFailures(t *testing.T) {
	setupConvertTestDB(t)
	seedOfflineTestNode(t)
	ctx := context.Background()

	stubConvertSeams(t, []convertNode{{NodeID: "node-1", NodeIP: "10.0.0.1"}},
		func(context.Context, string, *snapshotv1.ConvertRequest) (*snapshotv1.ConvertResponse, error) {
			return &snapshotv1.ConvertResponse{}, nil
		})

	// Missing artifact row.
	req := offlineTestReq(t, false, offlineTestManifest(t, false))
	_, err := ConvertOfflineTemplate(ctx, req)
	require.ErrorIs(t, err, ErrConvertOfflineConflict)
	require.Contains(t, err.Error(), "not pre-provisioned")

	// Not READY.
	require.NoError(t, store.db.Create(&models.RootfsArtifact{
		ArtifactID: offlineTestArtifactID, Status: "BUILDING",
		Ext4SHA256: offlineTestArtifactSHA, Ext4SizeBytes: offlineTestArtifactSz,
		MasterNodeIP: "http://master.example:8089", DownloadToken: "tok-target",
	}).Error)
	_, err = ConvertOfflineTemplate(ctx, req)
	require.ErrorIs(t, err, ErrConvertOfflineConflict)
	require.Contains(t, err.Error(), "not ready")

	require.NoError(t, store.db.Model(&models.RootfsArtifact{}).
		Where("artifact_id = ?", offlineTestArtifactID).Update("status", ArtifactStatusReady).Error)
	// SHA mismatch.
	require.NoError(t, store.db.Model(&models.RootfsArtifact{}).
		Where("artifact_id = ?", offlineTestArtifactID).Update("ext4_sha256", "different").Error)
	_, err = ConvertOfflineTemplate(ctx, req)
	require.ErrorIs(t, err, ErrConvertOfflineConflict)
	require.Contains(t, err.Error(), "sha256")
	require.NoError(t, store.db.Model(&models.RootfsArtifact{}).
		Where("artifact_id = ?", offlineTestArtifactID).Update("ext4_sha256", offlineTestArtifactSHA).Error)
	// Size mismatch.
	require.NoError(t, store.db.Model(&models.RootfsArtifact{}).
		Where("artifact_id = ?", offlineTestArtifactID).Update("ext4_size_bytes", int64(8192)).Error)
	_, err = ConvertOfflineTemplate(ctx, req)
	require.ErrorIs(t, err, ErrConvertOfflineConflict)
	require.Contains(t, err.Error(), "size")
	require.NoError(t, store.db.Model(&models.RootfsArtifact{}).
		Where("artifact_id = ?", offlineTestArtifactID).Update("ext4_size_bytes", offlineTestArtifactSz).Error)
	// Not downloadable: empty token.
	require.NoError(t, store.db.Model(&models.RootfsArtifact{}).
		Where("artifact_id = ?", offlineTestArtifactID).Update("download_token", "").Error)
	_, err = ConvertOfflineTemplate(ctx, req)
	require.ErrorIs(t, err, ErrConvertOfflineConflict)
	require.Contains(t, err.Error(), "not downloadable")
	require.NoError(t, store.db.Model(&models.RootfsArtifact{}).
		Where("artifact_id = ?", offlineTestArtifactID).Update("download_token", "tok-target").Error)

	// Unknown / unhealthy source node.
	req.SourceNodeID = "missing-node"
	_, err = ConvertOfflineTemplate(ctx, req)
	require.ErrorIs(t, err, ErrConvertNoCompatibleNode)
	req.SourceNodeID = ""
	listConvertNodesFn = func(string) []convertNode { return nil }
	_, err = ConvertOfflineTemplate(ctx, req)
	require.ErrorIs(t, err, ErrConvertNoCompatibleNode)
}

func TestConvertOfflineTemplateAliasConflict(t *testing.T) {
	setupConvertTestDB(t)
	seedOfflineTestNode(t)
	ctx := context.Background()
	seedOfflineTestArtifact(t, offlineTestArtifactID, offlineTestArtifactSHA, offlineTestArtifactSz)

	require.NoError(t, store.db.Create(&models.TemplateDefinition{
		TemplateID:     "tpl-existing-alias",
		DisplayName:    "offline-tpl",
		InstanceType:   "cubebox",
		Status:         StatusReady,
		Kind:           TemplateKindTemplate,
		StorageBackend: constants.SnapshotBackendCubestor,
	}).Error)
	called := false
	stubConvertSeams(t, []convertNode{{NodeID: "node-1", NodeIP: "10.0.0.1"}},
		func(context.Context, string, *snapshotv1.ConvertRequest) (*snapshotv1.ConvertResponse, error) {
			called = true
			return &snapshotv1.ConvertResponse{}, nil
		})
	_, err := ConvertOfflineTemplate(ctx, offlineTestReq(t, false, offlineTestManifest(t, false)))
	require.ErrorIs(t, err, ErrConvertOfflineConflict)
	require.Contains(t, err.Error(), "alias")
	require.False(t, called)
	existing, err := GetDefinition(ctx, "tpl-existing-alias")
	require.NoError(t, err)
	require.Equal(t, "offline-tpl", existing.DisplayName, "existing alias holder must not be stolen")
}

func TestConvertOfflineIdempotencyAndRetry(t *testing.T) {
	setupConvertTestDB(t)
	seedOfflineTestNode(t)
	ctx := context.Background()
	seedOfflineTestArtifact(t, offlineTestArtifactID, offlineTestArtifactSHA, offlineTestArtifactSz)

	calls := 0
	failing := true
	stubConvertSeams(t, []convertNode{{NodeID: "node-1", NodeIP: "10.0.0.1"}},
		func(context.Context, string, *snapshotv1.ConvertRequest) (*snapshotv1.ConvertResponse, error) {
			calls++
			if failing {
				return nil, errors.New("cubelet copy failed")
			}
			return &snapshotv1.ConvertResponse{RootfsSizeBytes: 4096}, nil
		})
	req := offlineTestReq(t, false, offlineTestManifest(t, false))
	failed, err := ConvertOfflineTemplate(ctx, req)
	require.ErrorContains(t, err, "cubelet copy failed")
	failedDef, err := GetDefinition(ctx, failed.ID)
	require.NoError(t, err)
	require.Equal(t, StatusFailed, failedDef.Status)
	require.Equal(t, "offline-tpl", failedDef.DisplayName)

	failing = false
	retried, err := ConvertOfflineTemplate(ctx, req)
	require.NoError(t, err)
	require.Equal(t, failed.ID, retried.ID)
	require.Equal(t, 2, calls)
	retriedDef, err := GetDefinition(ctx, retried.ID)
	require.NoError(t, err)
	require.Equal(t, StatusReady, retriedDef.Status)
	require.Equal(t, "offline-tpl", retriedDef.DisplayName)
	require.Empty(t, retriedDef.LastError)

	again, err := ConvertOfflineTemplate(ctx, req)
	require.NoError(t, err)
	require.Equal(t, failed.ID, again.ID)
	require.Equal(t, 2, calls, "READY target must not be copied again")

	// Same idempotency for snapshots.
	snapCalls := 0
	stubConvertSeams(t, []convertNode{{NodeID: "node-1", NodeIP: "10.0.0.1"}},
		func(context.Context, string, *snapshotv1.ConvertRequest) (*snapshotv1.ConvertResponse, error) {
			snapCalls++
			return &snapshotv1.ConvertResponse{RootfsSizeBytes: 4096}, nil
		})
	snapReq := offlineTestReq(t, true, offlineTestManifest(t, true))
	first, err := ConvertOfflineSnapshot(ctx, snapReq)
	require.NoError(t, err)
	second, err := ConvertOfflineSnapshot(ctx, snapReq)
	require.NoError(t, err)
	require.Equal(t, first.ID, second.ID)
	require.Equal(t, 1, snapCalls)
	rec, err := getSnapshotRecord(ctx, first.ID)
	require.NoError(t, err)
	require.Equal(t, "offline-snap", rec.DisplayName)

	// A drifted manifest must not overwrite a READY target.
	drift := offlineTestManifest(t, true)
	drift["component_versions"].(map[string]string)["cube-agent"] = "v0.7.3"
	drift["replicas"].([]any)[0].(map[string]any)["agent_version"] = "v0.7.3"
	_, err = ConvertOfflineSnapshot(ctx, offlineTestReq(t, true, drift))
	require.ErrorIs(t, err, ErrConvertRequestMismatch)
	require.Equal(t, 1, snapCalls)
}

func TestConvertOfflineRetryUsesExtendedLease(t *testing.T) {
	setupConvertTestDB(t)
	seedOfflineTestNode(t)
	ctx := context.Background()
	seedOfflineTestArtifact(t, offlineTestArtifactID, offlineTestArtifactSHA, offlineTestArtifactSz)

	calls := 0
	stubConvertSeams(t, []convertNode{{NodeID: "node-1", NodeIP: "10.0.0.1"}},
		func(context.Context, string, *snapshotv1.ConvertRequest) (*snapshotv1.ConvertResponse, error) {
			calls++
			return &snapshotv1.ConvertResponse{}, nil
		})
	targetID := convertedTargetID("tpl-", offlineTestSourceID, constants.SnapshotBackendCubestor)
	require.NoError(t, store.db.Create(&models.TemplateDefinition{
		TemplateID:     targetID,
		InstanceType:   "cubebox",
		Status:         StatusCreating,
		Kind:           TemplateKindTemplate,
		StorageBackend: constants.SnapshotBackendCubestor,
	}).Error)
	// Older than the default 15min convert lease but well inside the offline timeout.
	require.NoError(t, store.db.Table(constants.TemplateDefinitionTableName).
		Where("template_id = ?", targetID).
		Update("updated_at", time.Now().Add(-20*time.Minute)).Error)
	_, err := ConvertOfflineTemplate(ctx, offlineTestReq(t, false, offlineTestManifest(t, false)))
	require.ErrorIs(t, err, ErrTemplateAttemptInProgress)
	require.Equal(t, 0, calls)

	require.NoError(t, store.db.Table(constants.TemplateDefinitionTableName).
		Where("template_id = ?", targetID).
		Update("updated_at", time.Now().Add(-3*time.Hour)).Error)
	res, err := ConvertOfflineTemplate(ctx, offlineTestReq(t, false, offlineTestManifest(t, false)))
	require.NoError(t, err)
	require.Equal(t, targetID, res.ID)
	require.Equal(t, 1, calls)
	def, err := GetDefinition(ctx, targetID)
	require.NoError(t, err)
	require.Equal(t, StatusReady, def.Status)
	require.Equal(t, "offline-tpl", def.DisplayName)
}

func TestConvertOfflineTimeoutConfigurable(t *testing.T) {
	require.Equal(t, defaultOfflineConvertTimeout, OfflineConvertTimeout())
	t.Setenv(envOfflineConvertTimeout, "45m")
	require.Equal(t, 45*time.Minute, OfflineConvertTimeout())
	t.Setenv(envOfflineConvertTimeout, "90")
	require.Equal(t, 90*time.Second, OfflineConvertTimeout())
	t.Setenv(envOfflineConvertTimeout, "not-a-duration")
	require.Equal(t, defaultOfflineConvertTimeout, OfflineConvertTimeout())
}

func TestConvertOfflineManifestLegacyArtifactAndTrailingNewlineSHA(t *testing.T) {
	setupConvertTestDB(t)
	seedOfflineTestNode(t)
	ctx := context.Background()
	seedOfflineTestArtifact(t, offlineTestArtifactID, offlineTestArtifactSHA, offlineTestArtifactSz)

	m := offlineTestManifest(t, false)
	m["artifact"] = map[string]any{
		"artifact_id":     offlineTestArtifactID,
		"ext4_sha256":     offlineTestArtifactSHA,
		"ext4_size_bytes": offlineTestArtifactSz,
	}
	req := offlineTestReq(t, false, m)
	// Simulate sha256(source.json bytes) where source.json ends with a newline.
	sum := sha256.Sum256(append(append([]byte(nil), req.SourceManifest...), '\n'))
	req.SourceManifestSHA256 = hex.EncodeToString(sum[:])

	stubConvertSeams(t, []convertNode{{NodeID: "node-1", NodeIP: "10.0.0.1"}},
		func(context.Context, string, *snapshotv1.ConvertRequest) (*snapshotv1.ConvertResponse, error) {
			return &snapshotv1.ConvertResponse{RootfsSizeBytes: 4096}, nil
		})
	_, err := ConvertOfflineTemplate(ctx, req)
	require.NoError(t, err)
}

func TestConvertOfflineReplicaLocalityRefreshWithoutRestart(t *testing.T) {
	setupConvertTestDB(t)
	seedOfflineTestNode(t)
	ctx := context.Background()
	seedOfflineTestArtifact(t, offlineTestArtifactID, offlineTestArtifactSHA, offlineTestArtifactSz)
	stubConvertSeams(t, []convertNode{{NodeID: "node-1", NodeIP: "10.0.0.1"}},
		func(context.Context, string, *snapshotv1.ConvertRequest) (*snapshotv1.ConvertResponse, error) {
			return &snapshotv1.ConvertResponse{RootfsSizeBytes: 4096}, nil
		})
	res, err := ConvertOfflineSnapshot(ctx, offlineTestReq(t, true, offlineTestManifest(t, true)))
	require.NoError(t, err)
	require.NotNil(t, localcache.GetImageStateByNode(res.ID, "node-1"))
	cached, ok := getCachedTemplateLocality(res.ID)
	require.True(t, ok)
	require.Len(t, cached, 1)
	require.Equal(t, ReplicaStatusReady, cached[0].Status)
	require.False(t, cached[0].CleanupRequired)
}

func TestConvertOfflineWithoutArtifactLeavesSharedImageEmpty(t *testing.T) {
	setupConvertTestDB(t)
	seedOfflineTestNode(t)
	ctx := context.Background()

	var gotReq *snapshotv1.ConvertRequest
	stubConvertSeams(t, []convertNode{{NodeID: "node-1", NodeIP: "10.0.0.1"}},
		func(_ context.Context, _ string, req *snapshotv1.ConvertRequest) (*snapshotv1.ConvertResponse, error) {
			gotReq = req
			return &snapshotv1.ConvertResponse{RootfsSizeBytes: 4096}, nil
		})
	m := offlineTestManifest(t, false)
	m["rootfs_artifact_id"] = ""
	delete(m, "artifact")
	req := offlineTestReq(t, false, m)
	res, err := ConvertOfflineTemplate(ctx, req)
	require.NoError(t, err)
	require.NotNil(t, gotReq)
	require.Empty(t, gotReq.GetSharedImageVolume())
	require.Equal(t, req.SourceManifestSHA256, gotReq.GetSharedImageAnnotations()[OfflineSourceManifestSHA256Annotation])
	def, err := GetDefinition(ctx, res.ID)
	require.NoError(t, err)
	require.Empty(t, def.RootfsArtifactID)
	body := decodeRequestJSON(t, def.RequestJSON)
	ann := annotationsOf(t, body)
	require.NotContains(t, ann, constants.CubeAnnotationRootfsArtifactID)
	require.NotContains(t, ann, constants.CubeAnnotationRootfsImageVolume)
	require.NotContains(t, ann, constants.CubeAnnotationRootfsArtifactURL)
	replicas, err := ListReplicas(ctx, res.ID)
	require.NoError(t, err)
	require.Len(t, replicas, 1)
	require.Empty(t, replicas[0].ArtifactID)
}

func TestConvertOfflineSnapshotRejectsTemplateSourceKind(t *testing.T) {
	setupConvertTestDB(t)
	ctx := context.Background()
	m := offlineTestManifest(t, true)
	m["source_id"] = offlineTestSourceID
	m["source_kind"] = "template"
	req := offlineTestReq(t, false, m)
	req.SourceID = offlineTestSourceID
	req.SourcePackage = offlineTestPackage
	_, err := ConvertOfflineSnapshot(ctx, req)
	require.ErrorIs(t, err, ErrConvertOfflineInvalid)
}
