// Copyright (c) 2026 Tencent Inc.
// SPDX-License-Identifier: Apache-2.0
//

package storage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestOfflineSourceManifestAnnotationContract pins the literal annotation key
// shared with CubeMaster (templatecenter.OfflineSourceManifestSHA256Annotation).
func TestOfflineSourceManifestAnnotationContract(t *testing.T) {
	require.Equal(t, "_cubemigrate_source_manifest_sha256", OfflineSourceManifestSHA256Annotation)
}

// TestConvertOfflineT1GeneratedTemplateAndSnapshot validates real T1 export output against the
// Cubelet offline branch (source.json sha, raw sizes, metadata tree, catalog).
// It only runs when T7A_REAL_BUNDLES points to a directory with T2/bundle and S3/bundle.
func TestConvertOfflineT1GeneratedTemplateAndSnapshot(t *testing.T) {
	root := os.Getenv("T7A_REAL_BUNDLES")
	if root == "" {
		t.Skip("T7A_REAL_BUNDLES not set")
	}
	ops, _ := newConvertTestEnv(t)
	ctx := context.Background()

	run := func(caseName, sid, targetID string) {
		bundleDir := filepath.Join(root, caseName, "bundle")
		t.Setenv("CUBE_OFFLINE_SOURCE_ROOT", bundleDir)
		raw, err := os.ReadFile(filepath.Join(bundleDir, "cases", sid, "source.json"))
		require.NoError(t, err)
		sum := sha256.Sum256(raw)
		got, err := ConvertOfflinePackage(ctx, "cases/"+sid, "cubestor", targetID, hex.EncodeToString(sum[:]))
		require.NoError(t, err)
		require.Equal(t, targetID, got.SnapshotID)
		require.Equal(t, "cubestor", got.Backend)
		require.Equal(t, cowTemplateRootfsName(targetID), got.RootfsVol)
		require.Equal(t, cowTemplateMemoryName(targetID), got.MemoryVol)
	}
	run("T2", "tpl-3542bd11b17c4e8dbeae2ee6", "tpl-0123456789abcdef01234567")
	run("S3", "snap-4101ed9d9cdf402c85f14f2a", "snap-0123456789abcdef01234567")
	require.NotEmpty(t, ops.imported)
}
