// Copyright (c) 2026 Tencent Inc.
// SPDX-License-Identifier: Apache-2.0
//

package templatecenter

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tencentcloud/CubeSandbox/CubeMaster/pkg/base/constants"
)

// TestOfflineSourceManifestAnnotationContract pins the literal annotation key
// shared with Cubelet (storage.OfflineSourceManifestSHA256Annotation).
func TestOfflineSourceManifestAnnotationContract(t *testing.T) {
	require.Equal(t, "_cubemigrate_source_manifest_sha256", OfflineSourceManifestSHA256Annotation)
	require.Equal(t, "img-rfs-abc", cubestorSharedImageVolumeName("rfs-abc"))
}

// TestConvertOfflineT1GeneratedTemplateAndSnapshot validates real source.json files emitted by the
// T1 export CLI (cubemigrate) against Master's offline validation and dry-run.
// It only runs when T7A_REAL_BUNDLES points to a directory containing
// T2/bundle and S3/bundle.
func TestConvertOfflineT1GeneratedTemplateAndSnapshot(t *testing.T) {
	root := os.Getenv("T7A_REAL_BUNDLES")
	if root == "" {
		t.Skip("T7A_REAL_BUNDLES not set")
	}
	setupConvertTestDB(t)
	seedOfflineTestNode(t)
	ctx := context.Background()

	loadCase := func(caseName, sid string) (json.RawMessage, string, string) {
		dir := filepath.Join(root, caseName, "bundle", "cases", sid)
		raw, err := os.ReadFile(filepath.Join(dir, "source.json"))
		require.NoError(t, err)
		sum := sha256.Sum256(raw)
		return raw, hex.EncodeToString(sum[:]), "cases/" + sid
	}

	// T2: commit template with repaired rootfs; artifact matches T1 source.json.
	raw, sha, pkg := loadCase("T2", "tpl-3542bd11b17c4e8dbeae2ee6")
	var tmplManifest OfflineSourceManifest
	require.NoError(t, json.Unmarshal(raw, &tmplManifest))
	seedOfflineTestArtifact(t, tmplManifest.RootfsArtifactID, tmplManifest.Artifact.SHA256, tmplManifest.Artifact.SizeBytes)
	stubConvertSeams(t, []convertNode{{NodeID: "node-1", NodeIP: "10.0.0.1"}}, nil)
	res, err := ConvertOfflineTemplate(ctx, OfflineConvertRequest{
		SourceID:             tmplManifest.SourceID,
		SourceBackend:        OfflineSourceBackend,
		SourcePackage:        pkg,
		SourceManifest:       raw,
		SourceManifestSHA256: sha,
		TargetBackend:        constants.SnapshotBackendCubestor,
		DryRun:               true,
	})
	require.NoError(t, err)
	require.True(t, res.DryRun)
	require.Equal(t, "create", res.Plan.Action)
	require.NotEmpty(t, res.Plan.TargetID)
	require.Equal(t, "img-"+tmplManifest.RootfsArtifactID, res.Plan.SharedImageVolume)

	// S3: runtime snapshot with repaired rootfs.
	rawS, shaS, pkgS := loadCase("S3", "snap-4101ed9d9cdf402c85f14f2a")
	var snapManifest OfflineSourceManifest
	require.NoError(t, json.Unmarshal(rawS, &snapManifest))
	resS, err := ConvertOfflineSnapshot(ctx, OfflineConvertRequest{
		SourceID:             snapManifest.SourceID,
		SourceBackend:        OfflineSourceBackend,
		SourcePackage:        pkgS,
		SourceManifest:       rawS,
		SourceManifestSHA256: shaS,
		TargetBackend:        constants.SnapshotBackendCubestor,
		DryRun:               true,
	})
	require.NoError(t, err)
	require.True(t, resS.DryRun)
	require.Equal(t, "create", resS.Plan.Action)
	require.Equal(t, "e2e-snap-s3", resS.Plan.DisplayName)
	require.NotEmpty(t, resS.Plan.TargetID)
}
