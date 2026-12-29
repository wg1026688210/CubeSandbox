// Copyright (c) 2026 Tencent Inc.
// SPDX-License-Identifier: Apache-2.0
//

package storage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/tencentcloud/CubeSandbox/Cubelet/storage/cow"
)

type fakeConvertOps struct {
	dir          string
	resolved     []string
	imported     []string
	importSrcs   map[string]string
	createdTypes map[string]string
	deleted      []string

	resolveErr map[string]error
	importErr  map[string]error
	deleteErr  map[string]error
	readSize   map[string]uint64
	onImport   func(ctx context.Context, srcPath, dstName, volumeType string) error
}

func (f *fakeConvertOps) resolveSource(_ context.Context, _, name, _ string) (string, uint64, error) {
	f.resolved = append(f.resolved, name)
	if err, ok := f.resolveErr[name]; ok {
		return "", 0, err
	}
	size := uint64(4096)
	if override, ok := f.readSize[name]; ok {
		size = override
	}
	return filepath.Join(f.dir, "src-"+name), size, nil
}

func (f *fakeConvertOps) importVolume(ctx context.Context, srcPath, dstName, volumeType string) error {
	f.imported = append(f.imported, dstName)
	if f.importSrcs == nil {
		f.importSrcs = make(map[string]string)
	}
	f.importSrcs[dstName] = srcPath
	if f.createdTypes == nil {
		f.createdTypes = make(map[string]string)
	}
	f.createdTypes[dstName] = volumeType
	if f.onImport != nil {
		if err := f.onImport(ctx, srcPath, dstName, volumeType); err != nil {
			return err
		}
	}
	if err, ok := f.importErr[dstName]; ok {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(f.dir, dstName), []byte("virtual_size 4096\nflags full\n"), 0o644)
}

func (f *fakeConvertOps) deleteObject(ctx context.Context, name, _ string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.deleted = append(f.deleted, name)
	if err, ok := f.deleteErr[name]; ok {
		return err
	}
	_ = os.Remove(filepath.Join(f.dir, name))
	return nil
}

// newConvertTestEnv wires localStorage, catalog roots, and a fake ops into the
// convert path and restores every global on cleanup.
func newConvertTestEnv(t *testing.T) (*fakeConvertOps, string) {
	t.Helper()
	root := t.TempDir()
	cfg := &Config{StorageBackend: "cubecow", RootPath: root, DataPath: root}
	cfg.Cow.Cubestor.SharedDir = filepath.Join(root, "shared")
	prevStore := localStorage
	prevOps := packageConvertOps
	prevX := snapshotCatalogRootsSnapshot(cow.BackendXFS)
	prevC := snapshotCatalogRootsSnapshot(cow.BackendCubestor)
	localStorage = &local{config: cfg}
	ops := &fakeConvertOps{dir: t.TempDir()}
	packageConvertOps = ops
	localStorage.cubestorManager = &HybridStore{
		run: func(_ context.Context, _ string, args ...string) ([]byte, error) {
			bare := cubestorTestArgs(args)
			require.Equal(t, []string{"info", "--name"}, bare[:2])
			out, err := os.ReadFile(filepath.Join(ops.dir, bare[2]))
			if errors.Is(err, os.ErrNotExist) {
				// Absent volumes reach Cubelet as structured JSON errors.
				return cubestorTestJSONError(cubestorErrVolumeNotFound, "info", "info: "+bare[2]+" not found"), errors.New("exit status 1")
			}
			return out, err
		},
	}
	t.Cleanup(func() {
		localStorage = prevStore
		packageConvertOps = prevOps
		SetSnapshotCatalogRootsFor(cow.BackendXFS, prevX...)
		SetSnapshotCatalogRootsFor(cow.BackendCubestor, prevC...)
		snapshotCatalogMu.Lock()
		for _, ns := range snapshotCatalogs {
			clear(ns.index)
		}
		snapshotCatalogMu.Unlock()
	})
	SetSnapshotCatalogRootsFor(cow.BackendXFS, SnapshotKindRoot(cow.BackendXFS, SnapshotKindNormal))
	SetSnapshotCatalogRootsFor(cow.BackendCubestor, filepath.Join(CubestorSharedRoot(), SnapshotKindNormal))
	return ops, root
}

// seedConvertSource writes a source catalog with one rootfs and optional memory
// volume, plus a metadata file that must survive the conversion.
func seedConvertSource(t *testing.T, sourceID string, withMemory bool) {
	t.Helper()
	home := SnapshotHome(cow.BackendXFS, SnapshotKindNormal, sourceID)
	require.NoError(t, EnsureSnapshotPackage(cow.BackendXFS, home))
	meta := SnapshotMetaDir(cow.BackendXFS, SnapshotKindNormal, sourceID)
	require.NoError(t, os.WriteFile(filepath.Join(meta, "note.txt"), []byte("keep-me"), 0o644))
	entry := &SnapshotCatalogEntry{
		SnapshotID:        sourceID,
		SnapshotPath:      home,
		MetaDir:           meta,
		RootfsVol:         "src-rootfs",
		RootfsKind:        cowKindSnapshot,
		RootfsSizeBytes:   4096,
		SpecDir:           "2C2048M",
		ComponentVersions: map[string]string{"cube-agent": "v1"},
		Kind:              CatalogKindTemplate,
		Backend:           cow.BackendXFS,
	}
	if withMemory {
		entry.MemoryVol = "src-memory"
		entry.MemoryKind = cowKindSnapshot
	}
	require.NoError(t, WriteSnapshotCatalogFor(cow.BackendXFS, entry))
}

func TestConvertPackageCopiesCatalogAndKeepsNewID(t *testing.T) {
	ops, _ := newConvertTestEnv(t)

	sourceID := "tpl-source000000000000001"
	seedConvertSource(t, sourceID, true)

	targetID := "tpl-target000000000000001"
	got, err := ConvertPackage(context.Background(), "xfs", sourceID, "cubestor", targetID)
	require.NoError(t, err)
	require.Equal(t, targetID, got.SnapshotID)
	require.Equal(t, cow.BackendCubestor, got.Backend)
	require.Equal(t, cowTemplateRootfsName(targetID), got.RootfsVol)
	require.Equal(t, cowKindVolume, got.RootfsKind)
	require.Equal(t, cowTemplateMemoryName(targetID), got.MemoryVol)
	require.Equal(t, cowKindVolume, got.MemoryKind)
	require.Equal(t, "2C2048M", got.SpecDir)
	require.Equal(t, "v1", got.ComponentVersions["cube-agent"])

	note, err := os.ReadFile(filepath.Join(got.MetaDir, "note.txt"))
	require.NoError(t, err)
	require.Equal(t, "keep-me", string(note))
	_, err = os.Stat(filepath.Join(got.MetaDir, snapshotCatalogFileName))
	require.NoError(t, err)

	loaded, err := GetLocalSnapshotFor(context.Background(), cow.BackendCubestor, targetID)
	require.NoError(t, err)
	require.Equal(t, targetID, loaded.SnapshotID)
	link, err := os.Readlink(filepath.Join(got.SnapshotPath, "2C2048M"))
	require.NoError(t, err)
	require.Equal(t, SnapshotMetadataDir, link)
	require.Equal(t, []string{"src-rootfs", "src-memory"}, ops.resolved)
	require.Equal(t, []string{cowTemplateRootfsName(targetID), cowTemplateMemoryName(targetID)}, ops.imported)

	pauseID := "snap-pause0000000000000001"
	pauseHome := SnapshotHome(cow.BackendXFS, SnapshotKindNormal, pauseID)
	require.NoError(t, EnsureSnapshotPackage(cow.BackendXFS, pauseHome))
	require.NoError(t, WriteSnapshotCatalogFor(cow.BackendXFS, &SnapshotCatalogEntry{
		SnapshotID:   pauseID,
		SnapshotPath: pauseHome,
		MetaDir:      SnapshotMetaDir(cow.BackendXFS, SnapshotKindNormal, pauseID),
		RootfsVol:    "pause-rootfs",
		RootfsKind:   cowKindSnapshot,
		Kind:         CatalogKindPauseSnapshot,
		Backend:      cow.BackendXFS,
	}))
	_, err = ConvertPackage(context.Background(), "xfs", pauseID, "cubestor", "snap-target00000000000001")
	require.Error(t, err)
	require.Contains(t, err.Error(), "pause")
}

func TestConvertPackageRejectsSameBackendAndPause(t *testing.T) {
	_, err := ConvertPackage(context.Background(), "xfs", "tpl-a", "cow", "tpl-b")
	require.ErrorIs(t, err, ErrConvertSameBackend)
	_, err = ConvertPackage(context.Background(), "xfs", "tpl-a", "jfs", "tpl-b")
	require.ErrorIs(t, err, ErrConvertUnsupportedBackend)
	_, err = ConvertPackage(context.Background(), "cubestor", "tpl-a", "xfs", "tpl-b")
	require.ErrorIs(t, err, ErrConvertUnsupportedBackend)
}

func TestConvertPackageRejectsConcurrentSameTarget(t *testing.T) {
	targetID := "tpl-concurrent00000000001"
	release, err := acquireConvertTargetLock(targetID)
	require.NoError(t, err)
	defer release()

	_, err = acquireConvertTargetLock(targetID)
	require.ErrorIs(t, err, ErrConvertInProgress)

	otherID := "tpl-concurrent00000000002"
	releaseOther, err := acquireConvertTargetLock(otherID)
	require.NoError(t, err, "a different target ID must not be blocked")
	releaseOther()
}

func TestCopyRegularFileHonorsContextCancellation(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	dst := filepath.Join(dir, "dst")
	require.NoError(t, os.WriteFile(src, []byte("payload"), 0o644))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := copyRegularFile(ctx, src, dst)
	require.ErrorIs(t, err, context.Canceled)
}

func TestCopyMetaFilesRejectsMissingSourceDir(t *testing.T) {
	dst := filepath.Join(t.TempDir(), "meta")
	require.Error(t, copyMetaFiles(context.Background(), "", dst))
	require.Error(t, copyMetaFiles(context.Background(), filepath.Join(t.TempDir(), "does-not-exist"), dst))

	notADir := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(notADir, []byte("x"), 0o644))
	require.Error(t, copyMetaFiles(context.Background(), notADir, dst))
}

func TestConvertPackageRetryCleansPreviousAttempt(t *testing.T) {
	ops, _ := newConvertTestEnv(t)

	sourceID := "tpl-retry-source000000001"
	seedConvertSource(t, sourceID, false)

	targetID := "tpl-retry-target000000001"
	stageHome := SnapshotHome(cow.BackendCubestor, SnapshotKindNormal, targetID) + ".converting"
	require.NoError(t, EnsureSnapshotPackage(cow.BackendCubestor, stageHome))
	require.NoError(t, os.WriteFile(filepath.Join(stageHome, SnapshotMetadataDir, "partial.txt"), []byte("partial"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(ops.dir, cowTemplateRootfsName(targetID)), []byte("stale"), 0o644))

	got, err := ConvertPackage(context.Background(), "xfs", sourceID, "cubestor", targetID)
	require.NoError(t, err)
	require.Equal(t, targetID, got.SnapshotID)
	require.NoFileExists(t, filepath.Join(stageHome, SnapshotMetadataDir, "partial.txt"),
		"retry must remove the previous attempt's staging directory")
	require.Contains(t, ops.deleted, cowTemplateRootfsName(targetID),
		"retry must delete the previous attempt's volume before importing")
	require.NoFileExists(t, filepath.Join(got.MetaDir, "partial.txt"))
}

func TestConvertPackageFallsBackToImportedRootfsSize(t *testing.T) {
	_, _ = newConvertTestEnv(t)

	sourceID := "snap-nosize00000000000001"
	home := SnapshotHome(cow.BackendXFS, SnapshotKindNormal, sourceID)
	require.NoError(t, EnsureSnapshotPackage(cow.BackendXFS, home))
	meta := SnapshotMetaDir(cow.BackendXFS, SnapshotKindNormal, sourceID)
	require.NoError(t, WriteSnapshotCatalogFor(cow.BackendXFS, &SnapshotCatalogEntry{
		SnapshotID:   sourceID,
		SnapshotPath: home,
		MetaDir:      meta,
		RootfsVol:    "src-rootfs",
		RootfsKind:   cowKindSnapshot,
		SpecDir:      "2C2048M",
		Kind:         CatalogKindRuntimeSnapshot,
		Backend:      cow.BackendXFS,
	}))

	targetID := "snap-targetsize0000000001"
	got, err := ConvertPackage(context.Background(), "xfs", sourceID, "cubestor", targetID)
	require.NoError(t, err)
	require.Equal(t, uint64(4096), got.RootfsSizeBytes)
	require.Empty(t, got.MemoryVol)
	require.NoError(t, RemoveCubestorSnapshotMetadata(targetID))
}

func TestConvertPackageStagesBeforeAtomicRename(t *testing.T) {
	ops, _ := newConvertTestEnv(t)
	sourceID := "tpl-stage-source000000001"
	targetID := "tpl-stage-target0000000001"
	seedConvertSource(t, sourceID, true)

	finalHome := SnapshotHome(cow.BackendCubestor, SnapshotKindNormal, targetID)
	stageHome := finalHome + ".converting"
	var sawFinalBeforeRename bool

	ops.onImport = func(context.Context, string, string, string) error {
		if _, err := os.Stat(finalHome); err == nil {
			sawFinalBeforeRename = true
		}
		return nil
	}

	got, err := ConvertPackage(context.Background(), "xfs", sourceID, "cubestor", targetID)
	require.NoError(t, err)
	require.False(t, sawFinalBeforeRename, "the final package must not exist before the atomic rename")

	require.Equal(t, finalHome, got.SnapshotPath)
	require.NotContains(t, got.SnapshotPath, ".converting")
	require.NoDirExists(t, stageHome, "staging directory must be gone after the rename")

	require.FileExists(t, filepath.Join(got.MetaDir, snapshotCatalogFileName))
	require.FileExists(t, filepath.Join(got.MetaDir, "note.txt"))
	link, err := os.Readlink(filepath.Join(got.SnapshotPath, "2C2048M"))
	require.NoError(t, err)
	require.Equal(t, SnapshotMetadataDir, link)

	body, err := os.ReadFile(filepath.Join(got.MetaDir, snapshotCatalogFileName))
	require.NoError(t, err)
	require.NotContains(t, string(body), ".converting")
}

func TestConvertPackageStagingIsNotDiscoverable(t *testing.T) {
	_, _ = newConvertTestEnv(t)
	sourceID := "tpl-stage-source000000001"
	targetID := "tpl-stage-target0000000001"
	seedConvertSource(t, sourceID, false)

	stageHome := SnapshotHome(cow.BackendCubestor, SnapshotKindNormal, targetID) + ".converting"
	require.NoError(t, EnsureSnapshotPackage(cow.BackendCubestor, stageHome))
	require.NoError(t, os.WriteFile(filepath.Join(stageHome, SnapshotMetadataDir, "note.txt"), []byte("partial"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(stageHome, SnapshotMetadataDir, snapshotCatalogFileName), []byte("{}"), 0o644))

	_, err := GetLocalSnapshotFor(context.Background(), cow.BackendCubestor, targetID)
	require.ErrorIs(t, err, ErrSnapshotCatalogNotFound,
		"a staging package must never be discoverable as the target ID")
}

func TestConvertPackageFailedCopyLeavesNoVisiblePackage(t *testing.T) {
	ops, _ := newConvertTestEnv(t)
	sourceID := "tpl-stage-source000000001"
	targetID := "tpl-stage-target0000000001"
	seedConvertSource(t, sourceID, false)
	ops.resolveErr = map[string]error{"src-rootfs": errors.New("device resolve failed")}

	_, err := ConvertPackage(context.Background(), "xfs", sourceID, "cubestor", targetID)
	require.ErrorContains(t, err, "device resolve failed")

	finalHome := SnapshotHome(cow.BackendCubestor, SnapshotKindNormal, targetID)
	require.NoDirExists(t, finalHome, "a failed conversion must not publish a package")
	require.NoDirExists(t, finalHome+".converting", "staging must be cleaned after a failure")
	_, err = GetLocalSnapshotFor(context.Background(), cow.BackendCubestor, targetID)
	require.ErrorIs(t, err, ErrSnapshotCatalogNotFound)
}

func TestConvertPackageShimLinkFailureDiscards(t *testing.T) {
	ops, _ := newConvertTestEnv(t)
	sourceID := "tpl-stage-source000000001"
	targetID := "tpl-stage-target0000000001"
	home := SnapshotHome(cow.BackendXFS, SnapshotKindNormal, sourceID)
	require.NoError(t, EnsureSnapshotPackage(cow.BackendXFS, home))
	require.NoError(t, WriteSnapshotCatalogFor(cow.BackendXFS, &SnapshotCatalogEntry{
		SnapshotID:   sourceID,
		SnapshotPath: home,
		MetaDir:      SnapshotMetaDir(cow.BackendXFS, SnapshotKindNormal, sourceID),
		RootfsVol:    "src-rootfs",
		RootfsKind:   cowKindSnapshot,
		SpecDir:      "bad/spec",
		Kind:         CatalogKindTemplate,
		Backend:      cow.BackendXFS,
	}))

	_, err := ConvertPackage(context.Background(), "xfs", sourceID, "cubestor", targetID)
	require.Error(t, err)
	require.Contains(t, ops.deleted, cowTemplateRootfsName(targetID),
		"the imported rootfs must be discarded when the package cannot be finalized")
	require.NoDirExists(t, SnapshotHome(cow.BackendCubestor, SnapshotKindNormal, targetID))
	require.NoDirExists(t, SnapshotHome(cow.BackendCubestor, SnapshotKindNormal, targetID)+".converting")
}

func TestConvertPackageCancelsDuringRootfsImport(t *testing.T) {
	ops, _ := newConvertTestEnv(t)
	sourceID := "tpl-stage-source000000001"
	targetID := "tpl-cancel-target000000001"
	seedConvertSource(t, sourceID, false)

	ctx, cancel := context.WithCancel(context.Background())
	ops.onImport = func(_ context.Context, _, dstName, _ string) error {
		if dstName == cowTemplateRootfsName(targetID) {
			cancel()
		}
		return nil
	}

	_, err := ConvertPackage(ctx, "xfs", sourceID, "cubestor", targetID)
	require.ErrorIs(t, err, context.Canceled)
	require.Contains(t, ops.deleted, cowTemplateRootfsName(targetID),
		"partial rootfs volume must be deleted on an independent context after cancel")
	require.NoDirExists(t, SnapshotHome(cow.BackendCubestor, SnapshotKindNormal, targetID))
	require.NoDirExists(t, SnapshotHome(cow.BackendCubestor, SnapshotKindNormal, targetID)+".converting")
}

func TestConvertPackageCancelsDuringMetaCopy(t *testing.T) {
	ops, _ := newConvertTestEnv(t)
	sourceID := "tpl-stage-source000000001"
	targetID := "tpl-cancel-target000000001"
	seedConvertSource(t, sourceID, false)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := ConvertPackage(ctx, "xfs", sourceID, "cubestor", targetID)
	require.ErrorIs(t, err, context.Canceled)
	require.Empty(t, ops.resolved, "a canceled conversion must not start resolving source volumes")
	require.NoDirExists(t, SnapshotHome(cow.BackendCubestor, SnapshotKindNormal, targetID)+".converting")
}

func TestConvertPackageCleanupRunsAfterCancellation(t *testing.T) {
	ops, _ := newConvertTestEnv(t)
	sourceID := "tpl-stage-source000000001"
	targetID := "tpl-cancel-target000000001"
	seedConvertSource(t, sourceID, true)

	ctx, cancel := context.WithCancel(context.Background())
	ops.onImport = func(_ context.Context, _, dstName, _ string) error {
		if dstName == cowTemplateMemoryName(targetID) {
			cancel()
		}
		return nil
	}

	_, err := ConvertPackage(ctx, "xfs", sourceID, "cubestor", targetID)
	require.ErrorIs(t, err, context.Canceled)
	require.Contains(t, ops.deleted, cowTemplateRootfsName(targetID),
		"cleanup must run even though the request context is canceled")
	require.Contains(t, ops.deleted, cowTemplateMemoryName(targetID))
}

func TestConvertPackageLockReleasedAfterFailure(t *testing.T) {
	ops, _ := newConvertTestEnv(t)
	sourceID := "tpl-stage-source000000001"
	targetID := "tpl-stage-target0000000001"
	seedConvertSource(t, sourceID, false)
	ops.resolveErr = map[string]error{"src-rootfs": errors.New("boom")}

	_, err := ConvertPackage(context.Background(), "xfs", sourceID, "cubestor", targetID)
	require.Error(t, err)

	ops.resolveErr = nil
	got, err := ConvertPackage(context.Background(), "xfs", sourceID, "cubestor", targetID)
	require.NoError(t, err)
	require.Equal(t, targetID, got.SnapshotID)
}

func TestConvertPackageReusesCompletedPackage(t *testing.T) {
	ops, _ := newConvertTestEnv(t)
	sourceID := "tpl-stage-source000000001"
	targetID := "tpl-stage-target0000000001"
	seedConvertSource(t, sourceID, true)

	first, err := ConvertPackage(context.Background(), "xfs", sourceID, "cubestor", targetID)
	require.NoError(t, err)
	require.Equal(t, []string{"src-rootfs", "src-memory"}, ops.resolved)

	ops.resolved = nil
	ops.imported = nil
	ops.deleted = nil

	second, err := ConvertPackage(context.Background(), "xfs", sourceID, "cubestor", targetID)
	require.NoError(t, err)
	require.Equal(t, targetID, second.SnapshotID)
	require.Empty(t, ops.resolved, "a complete package must not be resolved again")
	require.Empty(t, ops.imported, "a complete package must not be imported again")
	require.Empty(t, ops.deleted, "a complete package must not be deleted")
	require.Equal(t, first.RootfsVol, second.RootfsVol)
}

func TestConvertPackageRechecksSharedVolumes(t *testing.T) {
	for _, tc := range []struct {
		name          string
		withMemory    bool
		missingMemory bool
		rootfsInfo    string
		wantImports   int
		wantErr       string
	}{
		{name: "missing memory", withMemory: true, missingMemory: true, wantImports: 2},
		{name: "incomplete rootfs", rootfsInfo: "virtual_size 4096\nflags clean\n", wantImports: 1},
		{name: "complete rootfs only"},
		{name: "info failed", withMemory: true, rootfsInfo: "invalid info", wantErr: "virtual_size missing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ops, _ := newConvertTestEnv(t)
			seedConvertSource(t, "tpl-src", tc.withMemory)
			convert := func() (*SnapshotCatalogEntry, error) {
				return ConvertPackage(context.Background(), "xfs", "tpl-src", "cubestor", "tpl-dst")
			}
			entry, err := convert()
			require.NoError(t, err)
			ops.deleted, ops.imported = nil, nil
			if tc.missingMemory {
				require.NoError(t, os.Remove(filepath.Join(ops.dir, entry.MemoryVol)))
			}
			if tc.rootfsInfo != "" {
				require.NoError(t, os.WriteFile(filepath.Join(ops.dir, entry.RootfsVol), []byte(tc.rootfsInfo), 0o644))
			}
			_, err = convert()
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
			} else {
				require.NoError(t, err)
			}
			require.Len(t, ops.imported, tc.wantImports)
			if tc.wantImports == 0 {
				require.Empty(t, ops.deleted)
			}
			if tc.withMemory {
				require.FileExists(t, filepath.Join(ops.dir, entry.MemoryVol))
			}
		})
	}
}

func TestConvertPackageRetryAfterImportFailure(t *testing.T) {
	ops, _ := newConvertTestEnv(t)
	sourceID := "tpl-stage-source000000001"
	targetID := "tpl-stage-target0000000001"
	seedConvertSource(t, sourceID, false)

	ops.importErr = map[string]error{cowTemplateRootfsName(targetID): errors.New("import failed")}
	_, err := ConvertPackage(context.Background(), "xfs", sourceID, "cubestor", targetID)
	require.ErrorContains(t, err, "import failed")
	require.Empty(t, ops.deleted, "a failed import does not establish ownership")
	require.NoDirExists(t, SnapshotHome(cow.BackendCubestor, SnapshotKindNormal, targetID))

	ops.importErr = nil
	ops.resolved = nil
	got, err := ConvertPackage(context.Background(), "xfs", sourceID, "cubestor", targetID)
	require.NoError(t, err)
	require.Equal(t, targetID, got.SnapshotID)
	require.Equal(t, []string{"src-rootfs"}, ops.resolved)
}

func TestConvertPackageMemoryFailureDeletesRootfs(t *testing.T) {
	ops, _ := newConvertTestEnv(t)
	sourceID := "tpl-stage-source000000001"
	targetID := "tpl-stage-target0000000001"
	seedConvertSource(t, sourceID, true)
	ops.resolveErr = map[string]error{"src-memory": errors.New("memory resolve failed")}

	_, err := ConvertPackage(context.Background(), "xfs", sourceID, "cubestor", targetID)
	require.ErrorContains(t, err, "memory resolve failed")
	require.Contains(t, ops.deleted, cowTemplateRootfsName(targetID))
	require.NoDirExists(t, SnapshotHome(cow.BackendCubestor, SnapshotKindNormal, targetID)+".converting")
}

func TestConvertPackageDoesNotTouchSource(t *testing.T) {
	ops, _ := newConvertTestEnv(t)
	sourceID := "tpl-stage-source000000001"
	targetID := "tpl-stage-target0000000001"
	seedConvertSource(t, sourceID, true)

	srcMeta := SnapshotMetaDir(cow.BackendXFS, SnapshotKindNormal, sourceID)

	ops.resolveErr = map[string]error{"src-memory": errors.New("boom")}
	_, err := ConvertPackage(context.Background(), "xfs", sourceID, "cubestor", targetID)
	require.Error(t, err)

	require.NotContains(t, ops.deleted, "src-rootfs", "source volumes must never be deleted")
	require.NotContains(t, ops.deleted, "src-memory", "source volumes must never be deleted")
	require.FileExists(t, filepath.Join(srcMeta, snapshotCatalogFileName), "source catalog must survive")
	require.FileExists(t, filepath.Join(srcMeta, "note.txt"), "source metadata must survive")

	src, err := GetLocalSnapshotFor(context.Background(), cow.BackendXFS, sourceID)
	require.NoError(t, err)
	require.Equal(t, "src-rootfs", src.RootfsVol)
}

func TestConvertPackageEmptySourceRootfsRejected(t *testing.T) {
	ops, _ := newConvertTestEnv(t)
	sourceID := "tpl-stage-source000000001"
	targetID := "tpl-stage-target0000000001"
	seedConvertSource(t, sourceID, false)
	ops.readSize = map[string]uint64{"src-rootfs": 0}

	_, err := ConvertPackage(context.Background(), "xfs", sourceID, "cubestor", targetID)
	require.ErrorContains(t, err, "empty")
	require.Empty(t, ops.imported, "no destination volume may be imported for an empty source")
}

func TestConvertPackageRejectsUnsafeIDs(t *testing.T) {
	_, root := newConvertTestEnv(t)
	sentinel := filepath.Join(root, "keep-me")
	require.NoError(t, os.WriteFile(sentinel, []byte("ok"), 0o644))

	for _, bad := range []string{"../escape", "a/b", "..", "tpl-ok/../../x"} {
		_, err := ConvertPackage(context.Background(), "xfs", "tpl-src", "cubestor", bad)
		require.Error(t, err, "target_id=%q must be rejected", bad)
		_, err = ConvertPackage(context.Background(), "xfs", bad, "cubestor", "tpl-dst")
		require.Error(t, err, "source_id=%q must be rejected", bad)
	}
	require.FileExists(t, sentinel)
}

func TestConvertPackageUsesTemplateAndSnapshotVolumeTypes(t *testing.T) {
	ops, _ := newConvertTestEnv(t)

	tplSrc := "tpl-type-src000000000001"
	tplDst := "tpl-type-dst000000000001"
	seedConvertSource(t, tplSrc, false)
	_, err := ConvertPackage(context.Background(), "xfs", tplSrc, "cubestor", tplDst)
	require.NoError(t, err)
	require.Equal(t, CubestorVolumeTypeTemplate, ops.createdTypes[cowTemplateRootfsName(tplDst)])

	snapSrc := "snap-type-src00000000001"
	snapDst := "snap-type-dst00000000001"
	srcHome := SnapshotHome(cow.BackendXFS, SnapshotKindNormal, snapSrc)
	require.NoError(t, EnsureSnapshotPackage(cow.BackendXFS, srcHome))
	require.NoError(t, WriteSnapshotCatalogFor(cow.BackendXFS, &SnapshotCatalogEntry{
		SnapshotID:   snapSrc,
		InstanceType: "cubebox",
		SnapshotPath: srcHome,
		MetaDir:      filepath.Join(srcHome, SnapshotMetadataDir),
		RootfsVol:    "snap-rootfs",
		RootfsKind:   cowKindSnapshot,
		Kind:         CatalogKindRuntimeSnapshot,
		Backend:      cow.BackendXFS,
	}))
	_, err = ConvertPackage(context.Background(), "xfs", snapSrc, "cubestor", snapDst)
	require.NoError(t, err)
	require.Equal(t, CubestorVolumeTypeSnapshot, ops.createdTypes[cowTemplateRootfsName(snapDst)])
}

func TestHybridStoreImportVolumeInvokesCubestorCLI(t *testing.T) {
	var gotArgs []string
	store := &HybridStore{
		cubestorCLIPath: "cubestorcli",
		sharedDir:       "/shared",
		localDir:        "/local",
		verifyCRC:       true,
		run: func(_ context.Context, _ string, args ...string) ([]byte, error) {
			gotArgs = append([]string(nil), args...)
			return nil, nil
		},
	}

	err := store.ImportVolume(context.Background(), "/xfs/volumes/src/src", "tpl-dst-rootfs", CubestorVolumeTypeTemplate)
	require.NoError(t, err)
	require.Equal(t, []string{
		"--quiet", "--error-format=json", "import",
		"--file", "/xfs/volumes/src/src",
		"--name", "tpl-dst-rootfs",
		"--type", CubestorVolumeTypeTemplate,
		"--verify",
		"--dir", "/shared",
		"--local-dir", "/local",
	}, gotArgs)

	store.run = func(context.Context, string, ...string) ([]byte, error) {
		return cubestorTestJSONError(cubestorErrVolumeAlreadyExists, "import", "/shared/tpl-dst-rootfs already exists"), errors.New("exit status 1")
	}
	err = store.ImportVolume(context.Background(), "/xfs/volumes/src/src", "tpl-dst-rootfs", CubestorVolumeTypeTemplate)
	require.ErrorIs(t, err, ErrCowObjectAlreadyExists)
	require.True(t, isCubestorImportConflictError(err))

	store.run = func(context.Context, string, ...string) ([]byte, error) {
		return []byte("cubestorcli: already exists"), errors.New("exit status 1")
	}
	err = store.ImportVolume(context.Background(), "/xfs/volumes/src/src", "tpl-dst-rootfs", CubestorVolumeTypeTemplate)
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrCowObjectAlreadyExists)
}

func TestConvertPackagePreservesConflictingVolume(t *testing.T) {
	for _, name := range []string{cowTemplateRootfsName("tpl-dst"), cowTemplateMemoryName("tpl-dst")} {
		t.Run(name, func(t *testing.T) {
			ops, _ := newConvertTestEnv(t)
			seedConvertSource(t, "tpl-src", true)
			path := filepath.Join(ops.dir, name)
			require.NoError(t, os.WriteFile(path, []byte("existing"), 0o600))
			ops.importErr = map[string]error{name: ErrCowObjectAlreadyExists}
			_, err := ConvertPackage(context.Background(), "xfs", "tpl-src", "cubestor", "tpl-dst")
			require.ErrorIs(t, err, ErrCowObjectAlreadyExists)
			require.NotContains(t, ops.deleted, name)
			require.FileExists(t, path)
		})
	}
}

func TestConvertPackagePreservesConflictingVolumeWhenCanceled(t *testing.T) {
	rootfsName := cowTemplateRootfsName("tpl-dst")
	memoryName := cowTemplateMemoryName("tpl-dst")
	for _, name := range []string{rootfsName, memoryName} {
		t.Run(name, func(t *testing.T) {
			ops, _ := newConvertTestEnv(t)
			seedConvertSource(t, "tpl-src", true)
			path := filepath.Join(ops.dir, name)
			require.NoError(t, os.WriteFile(path, []byte("existing"), 0o600))

			ctx, cancel := context.WithCancel(context.Background())
			ops.onImport = func(_ context.Context, _, dstName, _ string) error {
				if dstName == name {
					cancel()
					return fmt.Errorf("%w: name=%s kind=%s", ErrCowObjectAlreadyExists, dstName, cowKindVolume)
				}
				return nil
			}

			_, err := ConvertPackage(ctx, "xfs", "tpl-src", "cubestor", "tpl-dst")
			require.ErrorIs(t, err, ErrCowObjectAlreadyExists)
			require.NotContains(t, ops.deleted, name)
			require.FileExists(t, path)
			if name == memoryName {
				require.Contains(t, ops.deleted, rootfsName, "rootfs created by this attempt must still roll back")
			}
		})
	}
}

func TestConvertPackageRetriesFailedCleanup(t *testing.T) {
	ops, _ := newConvertTestEnv(t)
	seedConvertSource(t, "tpl-src", true)
	const target = "tpl-dst"
	stage := SnapshotHome(cow.BackendCubestor, SnapshotKindNormal, target) + ".converting"
	require.NoError(t, os.MkdirAll(stage, 0755))
	name := cowTemplateRootfsName(target)
	path := filepath.Join(ops.dir, name)
	require.NoError(t, os.WriteFile(path, []byte("partial"), 0600))
	ops.deleteErr = map[string]error{name: errors.New("temporary outage")}
	_, err := ConvertPackage(context.Background(), "xfs", "tpl-src", "cubestor", target)
	require.ErrorContains(t, err, "temporary outage")
	require.DirExists(t, stage)
	ops.deleteErr = nil
	ops.onImport = func(_ context.Context, _, dst, _ string) error {
		require.NoFileExists(t, filepath.Join(ops.dir, dst))
		return nil
	}
	_, err = ConvertPackage(context.Background(), "xfs", "tpl-src", "cubestor", target)
	require.NoError(t, err)
	require.NoDirExists(t, stage)
}

// ---- offline source conversion tests ----

func newOfflineTestEnv(t *testing.T) (*fakeConvertOps, string, string) {
	t.Helper()
	ops, root := newConvertTestEnv(t)
	offlineRoot := filepath.Join(root, "offline")
	require.NoError(t, os.MkdirAll(offlineRoot, 0o755))
	t.Setenv("CUBE_OFFLINE_SOURCE_ROOT", offlineRoot)
	return ops, root, offlineRoot
}

type offlineTestPackage struct {
	Key            string
	SourceID       string
	SourceKind     string
	TargetKind     string
	FsckRootfs     string
	Mode           string
	RootfsSize     int64
	MemorySize     int64
	RootfsFileSize int64
	MemoryFileSize int64
	SkipRootfs     bool
	SkipMemory     bool
	SkipMetadata   bool
	SkipSourceJSON bool
	SourceJSONBody []byte
	Mutate         func(map[string]any)
	After          func(t *testing.T, pkgDir string)
}

func writeOfflineTestDataFile(t *testing.T, path string, size int64) {
	t.Helper()
	f, err := os.Create(path)
	require.NoError(t, err)
	if size > 0 {
		_, err = f.Write(make([]byte, size))
		require.NoError(t, err)
	}
	require.NoError(t, f.Close())
}

func writeOfflineTestPackage(t *testing.T, root string, spec offlineTestPackage) (string, string) {
	t.Helper()
	require.NotEmpty(t, spec.Key)
	if spec.SourceKind == "" {
		spec.SourceKind = offlineSourceKindTemplate
	}
	if spec.TargetKind == "" {
		if spec.SourceKind == offlineSourceKindRuntimeSnapshot {
			spec.TargetKind = offlineTargetKindSnapshot
		} else {
			spec.TargetKind = offlineTargetKindTemplate
		}
	}
	if spec.FsckRootfs == "" {
		spec.FsckRootfs = "clean"
	}
	if spec.Mode == "" {
		spec.Mode = "full"
	}
	if spec.RootfsSize == 0 {
		spec.RootfsSize = 4096
	}
	if spec.MemorySize == 0 {
		spec.MemorySize = 8192
	}
	if spec.RootfsFileSize == 0 {
		spec.RootfsFileSize = spec.RootfsSize
	}
	if spec.MemoryFileSize == 0 {
		spec.MemoryFileSize = spec.MemorySize
	}
	sourceID := spec.SourceID
	if sourceID == "" {
		sourceID = filepath.Base(filepath.FromSlash(spec.Key))
	}
	pkgDir := filepath.Join(root, filepath.FromSlash(spec.Key))
	require.NoError(t, os.MkdirAll(filepath.Join(pkgDir, SnapshotMetadataDir, "snapshot"), 0o755))
	if !spec.SkipRootfs {
		writeOfflineTestDataFile(t, filepath.Join(pkgDir, offlineRootfsFileName), spec.RootfsFileSize)
	}
	if !spec.SkipMemory {
		writeOfflineTestDataFile(t, filepath.Join(pkgDir, offlineMemoryFileName), spec.MemoryFileSize)
	}
	if !spec.SkipMetadata {
		meta := filepath.Join(pkgDir, SnapshotMetadataDir)
		require.NoError(t, os.WriteFile(filepath.Join(meta, "metadata.json"),
			[]byte(`{"kernel_version":"k","image_version":"i","ch_version":"1.0.3","agent_version":"a","vm_res":{"cpu":2}}`), 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(meta, "snapshot", "config.json"),
			[]byte(`{"cpus":{"boot_vcpus":2}}`), 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(meta, "snapshot", "state.json"),
			[]byte(`{"id":"snapshot"}`), 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(meta, snapshotCatalogFileName),
			[]byte(`{"snapshot_id":"old","backend":"s3","memory_vol":"tpl-old-memory-snap","metadata_vol":"s3-meta-old","build_rootfs_vol":"tpl-old-build-rootfs","kind":"runtime_snapshot"}`), 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(meta, "note.txt"), []byte("keep-me"), 0o644))
	}
	manifestSHA := ""
	if !spec.SkipSourceJSON {
		var body []byte
		if len(spec.SourceJSONBody) > 0 {
			body = spec.SourceJSONBody
		} else {
			manifest := map[string]any{
				"schema_version":    1,
				"source_id":         sourceID,
				"source_kind":       spec.SourceKind,
				"target_kind":       spec.TargetKind,
				"instance_type":     "cubebox",
				"spec_dir":          "2C2048M",
				"mode":              spec.Mode,
				"rootfs_size_bytes": spec.RootfsSize,
				"memory_size_bytes": spec.MemorySize,
				"component_versions": map[string]any{
					"cube-agent":      "v0.7.2",
					"cube-image":      "guest-image-260820-1",
					"cube-kernel-scf": "sha256-25cd3633ca91",
					"cube-shim":       "v0.7.2",
				},
				"envd_init_hash": "envd-hash",
				"fsck":           map[string]any{"rootfs": spec.FsckRootfs},
			}
			if spec.Mutate != nil {
				spec.Mutate(manifest)
			}
			var err error
			body, err = json.MarshalIndent(manifest, "", "  ")
			require.NoError(t, err)
		}
		require.NoError(t, os.WriteFile(filepath.Join(pkgDir, offlineSourceManifestFileName), body, 0o644))
		sum := sha256.Sum256(body)
		manifestSHA = hex.EncodeToString(sum[:])
	}
	if spec.After != nil {
		spec.After(t, pkgDir)
	}
	return pkgDir, manifestSHA
}

func hashOfflineTree(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	require.NoError(t, filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		switch {
		case info.Mode()&os.ModeSymlink != 0:
			target, err := os.Readlink(path)
			if err != nil {
				return err
			}
			out[rel] = "symlink:" + target
		case info.IsDir():
			out[rel] = "dir"
		case info.Mode().IsRegular():
			body, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			sum := sha256.Sum256(body)
			out[rel] = "file:" + hex.EncodeToString(sum[:])
		default:
			out[rel] = "other:" + info.Mode().String()
		}
		return nil
	}))
	return out
}

func TestConvertOfflineTemplatePublishesV0AndKeepsSourceReadOnly(t *testing.T) {
	ops, _, offlineRoot := newOfflineTestEnv(t)
	key := "cases/tpl-src0000000000000001"
	target := "tpl-dst0000000000000001"
	pkgDir, _ := writeOfflineTestPackage(t, offlineRoot, offlineTestPackage{
		Key:        key,
		FsckRootfs: "repaired",
	})
	before := hashOfflineTree(t, pkgDir)

	got, err := ConvertOfflinePackage(context.Background(), key, "cubestor", target, "")
	require.NoError(t, err)
	require.Equal(t, target, got.SnapshotID)
	require.Equal(t, cow.BackendCubestor, got.Backend)
	require.Equal(t, CatalogKindTemplate, got.Kind)
	require.Equal(t, 0, got.CubestorMetadataVersion)
	require.Equal(t, "cubebox", got.InstanceType)
	require.Equal(t, "2C2048M", got.SpecDir)
	require.Equal(t, uint64(4096), got.RootfsSizeBytes)
	require.Equal(t, cowTemplateRootfsName(target), got.RootfsVol)
	require.Equal(t, cowKindVolume, got.RootfsKind)
	require.Equal(t, cowTemplateMemoryName(target), got.MemoryVol)
	require.Equal(t, cowKindVolume, got.MemoryKind)
	require.Equal(t, "envd-hash", got.EnvdInitHash)
	require.Equal(t, "v0.7.2", got.ComponentVersions["cube-agent"])
	require.Equal(t, "guest-image-260820-1", got.ComponentVersions["cube-image"])
	require.Equal(t, "sha256-25cd3633ca91", got.ComponentVersions["cube-kernel-scf"])
	require.Equal(t, "v0.7.2", got.ComponentVersions["cube-shim"])
	require.Equal(t, filepath.Join(CubestorSharedRoot(), SnapshotKindNormal, target), got.SnapshotPath)

	require.Empty(t, ops.resolved, "offline conversion must not resolve a live source volume")
	require.Equal(t, []string{cowTemplateRootfsName(target), cowTemplateMemoryName(target)}, ops.imported)
	require.Equal(t, CubestorVolumeTypeTemplate, ops.createdTypes[got.RootfsVol])
	require.Equal(t, CubestorVolumeTypeTemplate, ops.createdTypes[got.MemoryVol])
	require.Equal(t, filepath.Join(pkgDir, offlineRootfsFileName), ops.importSrcs[got.RootfsVol])
	require.Equal(t, filepath.Join(pkgDir, offlineMemoryFileName), ops.importSrcs[got.MemoryVol])

	require.FileExists(t, filepath.Join(got.MetaDir, snapshotCatalogFileName))
	require.FileExists(t, filepath.Join(got.MetaDir, "metadata.json"))
	require.FileExists(t, filepath.Join(got.MetaDir, "snapshot", "config.json"))
	require.FileExists(t, filepath.Join(got.MetaDir, "snapshot", "state.json"))
	note, err := os.ReadFile(filepath.Join(got.MetaDir, "note.txt"))
	require.NoError(t, err)
	require.Equal(t, "keep-me", string(note))

	body, err := os.ReadFile(filepath.Join(got.MetaDir, snapshotCatalogFileName))
	require.NoError(t, err)
	catalog := string(body)
	require.Contains(t, catalog, `"backend": "cubestor"`)
	require.Contains(t, catalog, `"kind": "template"`)
	require.Contains(t, catalog, `"memory_vol": "`+cowTemplateMemoryName(target)+`"`)
	require.NotContains(t, catalog, `"backend": "s3"`)
	require.NotContains(t, catalog, "metadata_vol")
	require.NotContains(t, catalog, "build_rootfs_vol")
	require.NotContains(t, catalog, "memory-snap")
	require.NotContains(t, catalog, "cubestor_metadata_version")

	link, err := os.Readlink(filepath.Join(got.SnapshotPath, "2C2048M"))
	require.NoError(t, err)
	require.Equal(t, SnapshotMetadataDir, link)
	require.NoFileExists(t, filepath.Join(got.SnapshotPath, ".metadata-published"))
	require.Equal(t, before, hashOfflineTree(t, pkgDir), "source package must stay unmodified")
}

func TestConvertOfflineAcceptsExplicitLossyRepair(t *testing.T) {
	ops, _, offlineRoot := newOfflineTestEnv(t)
	key := "cases/tpl-src0000000000000002"
	target := "tpl-dst0000000000000002"
	_, _ = writeOfflineTestPackage(t, offlineRoot, offlineTestPackage{
		Key: key,
		Mutate: func(m map[string]any) {
			m["fsck"] = map[string]any{
				"rootfs": "repaired", "lossy": true, "accepted_lossy": true,
			}
		},
	})
	got, err := ConvertOfflinePackage(context.Background(), key, "cubestor", target, "")
	require.NoError(t, err)
	require.Equal(t, target, got.SnapshotID)
	require.NotEmpty(t, ops.imported)
}

func TestConvertOfflineSnapshotPublishesV1(t *testing.T) {
	ops, _, offlineRoot := newOfflineTestEnv(t)
	key := "bundles/b1/cases/snap-src0000000000000001"
	target := "snap-dst0000000000000001"
	pkgDir, _ := writeOfflineTestPackage(t, offlineRoot, offlineTestPackage{
		Key:        key,
		SourceKind: offlineSourceKindRuntimeSnapshot,
	})
	before := hashOfflineTree(t, pkgDir)

	got, err := ConvertOfflinePackage(context.Background(), key, "cubestor", target, "")
	require.NoError(t, err)
	require.Equal(t, CatalogKindRuntimeSnapshot, got.Kind)
	require.Equal(t, 1, got.CubestorMetadataVersion)
	localHome := filepath.Join(CubestorLocalStorageRoot(), SnapshotKindNormal, target)
	require.Equal(t, localHome, got.SnapshotPath)
	require.Equal(t, cowTemplateRootfsName(target), got.RootfsVol)
	require.Equal(t, cowTemplateMemoryName(target), got.MemoryVol)
	require.Equal(t, CubestorVolumeTypeSnapshot, ops.createdTypes[got.RootfsVol])
	require.Equal(t, CubestorVolumeTypeSnapshot, ops.createdTypes[got.MemoryVol])

	localCatalog, err := os.ReadFile(filepath.Join(got.MetaDir, snapshotCatalogFileName))
	require.NoError(t, err)
	require.Contains(t, string(localCatalog), `"cubestor_metadata_version": 1`)
	require.Contains(t, string(localCatalog), `"kind": "runtime_snapshot"`)

	sharedHome := filepath.Join(CubestorSharedRoot(), SnapshotKindNormal, target)
	require.FileExists(t, filepath.Join(sharedHome, SnapshotMetadataDir, snapshotCatalogFileName))
	marker, err := os.ReadFile(filepath.Join(sharedHome, ".metadata-published"))
	require.NoError(t, err)
	require.Equal(t, target, string(marker))
	published, err := readSnapshotCatalogFile(filepath.Join(sharedHome, SnapshotMetadataDir, snapshotCatalogFileName))
	require.NoError(t, err)
	require.Equal(t, sharedHome, published.SnapshotPath)
	require.Equal(t, filepath.Join(sharedHome, SnapshotMetadataDir), published.MetaDir)
	require.Equal(t, cowTemplateRootfsName(target), published.RootfsVol)
	require.Equal(t, cowTemplateMemoryName(target), published.MemoryVol)

	link, err := os.Readlink(filepath.Join(got.SnapshotPath, "2C2048M"))
	require.NoError(t, err)
	require.Equal(t, SnapshotMetadataDir, link)
	require.Equal(t, before, hashOfflineTree(t, pkgDir), "source package must stay unmodified")
}

func TestConvertOfflineIsIdempotentWithoutSource(t *testing.T) {
	for _, tc := range []struct {
		name       string
		sourceKind string
		key        string
		target     string
	}{
		{name: "template", sourceKind: offlineSourceKindTemplate, key: "cases/tpl-src0000000000000001", target: "tpl-dst0000000000000001"},
		{name: "snapshot", sourceKind: offlineSourceKindRuntimeSnapshot, key: "cases/snap-src0000000000000001", target: "snap-dst0000000000000001"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ops, _, offlineRoot := newOfflineTestEnv(t)
			pkgDir, _ := writeOfflineTestPackage(t, offlineRoot, offlineTestPackage{
				Key:        tc.key,
				SourceKind: tc.sourceKind,
			})
			first, err := ConvertOfflinePackage(context.Background(), tc.key, "cubestor", tc.target, "")
			require.NoError(t, err)
			ops.imported, ops.resolved, ops.deleted = nil, nil, nil

			require.NoError(t, os.RemoveAll(pkgDir), "test simulates a retry after the source bundle is gone")
			second, err := ConvertOfflinePackage(context.Background(), tc.key, "cubestor", tc.target, "")
			require.NoError(t, err)
			require.Equal(t, first.SnapshotID, second.SnapshotID)
			require.Empty(t, ops.imported, "a complete package must not be imported again")
			require.Empty(t, ops.resolved)
			require.Empty(t, ops.deleted)
		})
	}
}

func TestConvertOfflineFailureRollsBackAndKeepsSource(t *testing.T) {
	key := "cases/tpl-src0000000000000001"
	target := "tpl-dst0000000000000001"
	finalHome := SnapshotHome(cow.BackendCubestor, SnapshotKindNormal, target)

	t.Run("memory import fails", func(t *testing.T) {
		ops, _, offlineRoot := newOfflineTestEnv(t)
		pkgDir, _ := writeOfflineTestPackage(t, offlineRoot, offlineTestPackage{Key: key})
		before := hashOfflineTree(t, pkgDir)
		ops.importErr = map[string]error{cowTemplateMemoryName(target): errors.New("memory import failed")}
		_, err := ConvertOfflinePackage(context.Background(), key, "cubestor", target, "")
		require.ErrorContains(t, err, "memory import failed")
		require.Contains(t, ops.deleted, cowTemplateRootfsName(target))
		require.NotContains(t, ops.deleted, cowTemplateMemoryName(target), "a failed import does not establish ownership")
		require.NoDirExists(t, finalHome)
		require.NoDirExists(t, finalHome+".converting")
		require.Equal(t, before, hashOfflineTree(t, pkgDir))
	})

	t.Run("rootfs import fails", func(t *testing.T) {
		ops, _, offlineRoot := newOfflineTestEnv(t)
		pkgDir, _ := writeOfflineTestPackage(t, offlineRoot, offlineTestPackage{Key: key})
		ops.importErr = map[string]error{cowTemplateRootfsName(target): errors.New("rootfs import failed")}
		_, err := ConvertOfflinePackage(context.Background(), key, "cubestor", target, "")
		require.ErrorContains(t, err, "rootfs import failed")
		require.Empty(t, ops.deleted)
		require.NoDirExists(t, finalHome)
		require.DirExists(t, pkgDir)
	})

	t.Run("cancel during memory import", func(t *testing.T) {
		ops, _, offlineRoot := newOfflineTestEnv(t)
		pkgDir, _ := writeOfflineTestPackage(t, offlineRoot, offlineTestPackage{Key: key})
		before := hashOfflineTree(t, pkgDir)
		ctx, cancel := context.WithCancel(context.Background())
		ops.onImport = func(_ context.Context, _, dstName, _ string) error {
			if dstName == cowTemplateMemoryName(target) {
				cancel()
			}
			return nil
		}
		_, err := ConvertOfflinePackage(ctx, key, "cubestor", target, "")
		require.ErrorIs(t, err, context.Canceled)
		require.Contains(t, ops.deleted, cowTemplateRootfsName(target))
		require.Contains(t, ops.deleted, cowTemplateMemoryName(target))
		require.NoDirExists(t, finalHome)
		require.NoDirExists(t, finalHome+".converting")
		require.Equal(t, before, hashOfflineTree(t, pkgDir))
	})

	t.Run("conflicting volume is preserved", func(t *testing.T) {
		ops, _, offlineRoot := newOfflineTestEnv(t)
		writeOfflineTestPackage(t, offlineRoot, offlineTestPackage{Key: key})
		rootfsName := cowTemplateRootfsName(target)
		path := filepath.Join(ops.dir, rootfsName)
		require.NoError(t, os.WriteFile(path, []byte("existing"), 0o600))
		ops.importErr = map[string]error{rootfsName: ErrCowObjectAlreadyExists}
		_, err := ConvertOfflinePackage(context.Background(), key, "cubestor", target, "")
		require.ErrorIs(t, err, ErrCowObjectAlreadyExists)
		require.NotContains(t, ops.deleted, rootfsName)
		require.FileExists(t, path)
		require.NoDirExists(t, finalHome)
	})

	t.Run("canceled before staging", func(t *testing.T) {
		ops, _, offlineRoot := newOfflineTestEnv(t)
		pkgDir, _ := writeOfflineTestPackage(t, offlineRoot, offlineTestPackage{Key: key})
		before := hashOfflineTree(t, pkgDir)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := ConvertOfflinePackage(ctx, key, "cubestor", target, "")
		require.ErrorIs(t, err, context.Canceled)
		require.Empty(t, ops.imported)
		require.NoDirExists(t, finalHome)
		require.NoDirExists(t, finalHome+".converting")
		require.Equal(t, before, hashOfflineTree(t, pkgDir))
	})
}

func TestConvertOfflineRejectsInvalidManifest(t *testing.T) {
	key := "cases/tpl-src0000000000000001"
	target := "tpl-dst0000000000000001"
	components := func(m map[string]any) map[string]any {
		return m["component_versions"].(map[string]any)
	}
	for _, tc := range []struct {
		name    string
		mutate  func(map[string]any)
		wantErr string
	}{
		{name: "schema version", mutate: func(m map[string]any) { m["schema_version"] = 2 }, wantErr: "schema_version"},
		{name: "pause source kind", mutate: func(m map[string]any) {
			m["source_kind"] = "pause_snapshot"
			m["target_kind"] = "pause_snapshot"
		}, wantErr: "pause"},
		{name: "pause target kind", mutate: func(m map[string]any) { m["target_kind"] = "pause_snapshot" }, wantErr: "pause"},
		{name: "unknown source kind", mutate: func(m map[string]any) { m["source_kind"] = "sandbox" }, wantErr: "source_kind"},
		{name: "target kind mismatch", mutate: func(m map[string]any) { m["target_kind"] = "snapshot" }, wantErr: "target_kind"},
		{name: "mode fs-only", mutate: func(m map[string]any) { m["mode"] = "fs-only" }, wantErr: "mode"},
		{name: "mode missing", mutate: func(m map[string]any) { m["mode"] = "" }, wantErr: "mode"},
		{name: "fsck quarantined", mutate: func(m map[string]any) { m["fsck"] = map[string]any{"rootfs": "quarantined"} }, wantErr: "fsck"},
		{name: "fsck failed", mutate: func(m map[string]any) { m["fsck"] = map[string]any{"rootfs": "failed"} }, wantErr: "fsck"},
		{name: "fsck missing", mutate: func(m map[string]any) { delete(m, "fsck") }, wantErr: "fsck"},
		{name: "fsck lossy not accepted", mutate: func(m map[string]any) {
			m["fsck"] = map[string]any{"rootfs": "repaired", "lossy": true}
		}, wantErr: "lossy"},
		{name: "fsck accepted_lossy without lossy", mutate: func(m map[string]any) {
			m["fsck"] = map[string]any{"rootfs": "repaired", "accepted_lossy": true}
		}, wantErr: "lossy"},
		{name: "missing component", mutate: func(m map[string]any) { delete(components(m), "cube-shim") }, wantErr: "component_versions"},
		{name: "empty component", mutate: func(m map[string]any) { components(m)["cube-image"] = " " }, wantErr: "component_versions"},
		{name: "components missing", mutate: func(m map[string]any) { delete(m, "component_versions") }, wantErr: "component_versions"},
		{name: "rootfs size zero", mutate: func(m map[string]any) { m["rootfs_size_bytes"] = 0 }, wantErr: "rootfs_size_bytes"},
		{name: "rootfs size unaligned", mutate: func(m map[string]any) { m["rootfs_size_bytes"] = 4097 }, wantErr: "aligned"},
		{name: "rootfs size mismatch", mutate: func(m map[string]any) { m["rootfs_size_bytes"] = 8192 }, wantErr: "does not match"},
		{name: "memory size zero", mutate: func(m map[string]any) { m["memory_size_bytes"] = 0 }, wantErr: "memory_size_bytes"},
		{name: "memory size unaligned", mutate: func(m map[string]any) { m["memory_size_bytes"] = 8193 }, wantErr: "aligned"},
		{name: "memory size mismatch", mutate: func(m map[string]any) { m["memory_size_bytes"] = 4096 }, wantErr: "does not match"},
		{name: "source id mismatch", mutate: func(m map[string]any) { m["source_id"] = "tpl-other" }, wantErr: "source_id"},
		{name: "unsafe source id", mutate: func(m map[string]any) { m["source_id"] = "../escape" }, wantErr: "invalid offline source_id"},
		{name: "source id missing", mutate: func(m map[string]any) { m["source_id"] = "" }, wantErr: "source_id"},
		{name: "invalid spec dir", mutate: func(m map[string]any) { m["spec_dir"] = "bad/spec" }, wantErr: "spec_dir"},
		{name: "empty instance type", mutate: func(m map[string]any) { m["instance_type"] = "" }, wantErr: "instance_type"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ops, _, offlineRoot := newOfflineTestEnv(t)
			writeOfflineTestPackage(t, offlineRoot, offlineTestPackage{Key: key, Mutate: tc.mutate})
			_, err := ConvertOfflinePackage(context.Background(), key, "cubestor", target, "")
			require.ErrorContains(t, err, tc.wantErr)
			require.Empty(t, ops.imported)
			require.NoDirExists(t, SnapshotHome(cow.BackendCubestor, SnapshotKindNormal, target))
		})
	}
}

func TestConvertOfflineRejectsInvalidPackageFiles(t *testing.T) {
	key := "cases/tpl-src0000000000000001"
	target := "tpl-dst0000000000000001"
	meta := func(pkgDir string) string { return filepath.Join(pkgDir, SnapshotMetadataDir) }
	for _, tc := range []struct {
		name    string
		spec    offlineTestPackage
		after   func(t *testing.T, pkgDir string)
		wantErr string
	}{
		{name: "missing metadata.json", wantErr: "metadata.json", after: func(t *testing.T, pkgDir string) {
			require.NoError(t, os.Remove(filepath.Join(meta(pkgDir), "metadata.json")))
		}},
		{name: "missing config.json", wantErr: "config.json", after: func(t *testing.T, pkgDir string) {
			require.NoError(t, os.Remove(filepath.Join(meta(pkgDir), "snapshot", "config.json")))
		}},
		{name: "missing state.json", wantErr: "state.json", after: func(t *testing.T, pkgDir string) {
			require.NoError(t, os.Remove(filepath.Join(meta(pkgDir), "snapshot", "state.json")))
		}},
		{name: "missing memory.raw", spec: offlineTestPackage{SkipMemory: true}, wantErr: "memory.raw"},
		{name: "missing rootfs.raw", spec: offlineTestPackage{SkipRootfs: true}, wantErr: "rootfs.raw"},
		{name: "empty memory.raw", wantErr: "empty", after: func(t *testing.T, pkgDir string) {
			require.NoError(t, os.Truncate(filepath.Join(pkgDir, offlineMemoryFileName), 0))
		}},
		{name: "unaligned rootfs.raw", wantErr: "aligned", after: func(t *testing.T, pkgDir string) {
			require.NoError(t, os.WriteFile(filepath.Join(pkgDir, offlineRootfsFileName), make([]byte, 4097), 0o644))
		}},
		{name: "unaligned memory.raw", wantErr: "aligned", after: func(t *testing.T, pkgDir string) {
			require.NoError(t, os.WriteFile(filepath.Join(pkgDir, offlineMemoryFileName), make([]byte, 4097), 0o644))
		}},
		{name: "rootfs.raw symlink", wantErr: "regular file", after: func(t *testing.T, pkgDir string) {
			path := filepath.Join(pkgDir, offlineRootfsFileName)
			require.NoError(t, os.Remove(path))
			require.NoError(t, os.Symlink("/etc/hostname", path))
		}},
		{name: "rootfs.raw fifo", wantErr: "regular file", after: func(t *testing.T, pkgDir string) {
			path := filepath.Join(pkgDir, offlineRootfsFileName)
			require.NoError(t, os.Remove(path))
			require.NoError(t, syscall.Mkfifo(path, 0o600))
		}},
		{name: "memory.raw symlink", wantErr: "regular file", after: func(t *testing.T, pkgDir string) {
			path := filepath.Join(pkgDir, offlineMemoryFileName)
			require.NoError(t, os.Remove(path))
			require.NoError(t, os.Symlink("/etc/hostname", path))
		}},
		{name: "metadata dir missing", wantErr: "metadata", after: func(t *testing.T, pkgDir string) {
			require.NoError(t, os.RemoveAll(meta(pkgDir)))
		}},
		{name: "metadata dir symlink", wantErr: "symlink", after: func(t *testing.T, pkgDir string) {
			realMeta := filepath.Join(pkgDir, "real-metadata")
			require.NoError(t, os.Rename(meta(pkgDir), realMeta))
			require.NoError(t, os.Symlink(realMeta, meta(pkgDir)))
		}},
		{name: "metadata symlink file", wantErr: "symlink", after: func(t *testing.T, pkgDir string) {
			require.NoError(t, os.Symlink("outside", filepath.Join(meta(pkgDir), "leak.json")))
		}},
		{name: "metadata nested symlink", wantErr: "symlink", after: func(t *testing.T, pkgDir string) {
			require.NoError(t, os.Symlink("outside", filepath.Join(meta(pkgDir), "snapshot", "leak.json")))
		}},
		{name: "metadata symlink dir", wantErr: "symlink", after: func(t *testing.T, pkgDir string) {
			require.NoError(t, os.Symlink("/tmp", filepath.Join(meta(pkgDir), "linkdir")))
		}},
		{name: "metadata fifo", wantErr: "non-regular", after: func(t *testing.T, pkgDir string) {
			require.NoError(t, syscall.Mkfifo(filepath.Join(meta(pkgDir), "fifo.json"), 0o600))
		}},
		{name: "metadata socket", wantErr: "non-regular", after: func(t *testing.T, pkgDir string) {
			makeOfflineTestSocket(t, filepath.Join(meta(pkgDir), "sock.json"))
		}},
		{name: "metadata oversized file", wantErr: "exceeds", after: func(t *testing.T, pkgDir string) {
			path := filepath.Join(meta(pkgDir), "big.json")
			f, err := os.Create(path)
			require.NoError(t, err)
			require.NoError(t, f.Truncate(maxOfflineMetadataFileBytes+1))
			require.NoError(t, f.Close())
		}},
		{name: "metadata invalid json", wantErr: "metadata.json", after: func(t *testing.T, pkgDir string) {
			require.NoError(t, os.WriteFile(filepath.Join(meta(pkgDir), "metadata.json"), []byte("not-json"), 0o644))
		}},
		{name: "state json array", wantErr: "state.json", after: func(t *testing.T, pkgDir string) {
			require.NoError(t, os.WriteFile(filepath.Join(meta(pkgDir), "snapshot", "state.json"), []byte("[]"), 0o644))
		}},
		{name: "config json trailing data", wantErr: "config.json", after: func(t *testing.T, pkgDir string) {
			require.NoError(t, os.WriteFile(filepath.Join(meta(pkgDir), "snapshot", "config.json"), []byte("{} {}"), 0o644))
		}},
		{name: "source.json missing", spec: offlineTestPackage{SkipSourceJSON: true}, wantErr: "source.json"},
		{name: "source.json invalid json", spec: offlineTestPackage{SourceJSONBody: []byte("{")}, wantErr: "parse offline source.json"},
		{name: "source.json symlink", wantErr: "regular file", after: func(t *testing.T, pkgDir string) {
			path := filepath.Join(pkgDir, offlineSourceManifestFileName)
			require.NoError(t, os.Remove(path))
			require.NoError(t, os.Symlink("/etc/hostname", path))
		}},
		{name: "source.json oversized", spec: offlineTestPackage{SourceJSONBody: make([]byte, maxOfflineSourceManifestBytes+1)}, wantErr: "out of range"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ops, _, offlineRoot := newOfflineTestEnv(t)
			spec := tc.spec
			spec.Key = key
			spec.After = tc.after
			writeOfflineTestPackage(t, offlineRoot, spec)
			_, err := ConvertOfflinePackage(context.Background(), key, "cubestor", target, "")
			require.Error(t, err)
			require.ErrorContains(t, err, tc.wantErr)
			require.Empty(t, ops.imported)
			require.NoDirExists(t, SnapshotHome(cow.BackendCubestor, SnapshotKindNormal, target))
		})
	}
}

func makeOfflineTestSocket(t *testing.T, path string) {
	t.Helper()
	// sun_path is limited to 108 bytes, so bind in a short temp dir and move
	// the socket node to the package metadata path.
	tmpDir, err := os.MkdirTemp("/tmp", "sock")
	require.NoError(t, err)
	defer os.RemoveAll(tmpDir)
	sockPath := filepath.Join(tmpDir, "s")
	fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	require.NoError(t, err)
	require.NoError(t, syscall.Bind(fd, &syscall.SockaddrUnix{Name: sockPath}))
	require.NoError(t, syscall.Close(fd))
	require.NoError(t, os.Rename(sockPath, path))
}

func TestConvertOfflineRejectsMetadataDevice(t *testing.T) {
	_, _, offlineRoot := newOfflineTestEnv(t)
	key := "cases/tpl-src0000000000000001"
	pkgDir, _ := writeOfflineTestPackage(t, offlineRoot, offlineTestPackage{Key: key})
	path := filepath.Join(pkgDir, SnapshotMetadataDir, "dev.json")
	if err := syscall.Mknod(path, syscall.S_IFBLK|0o600, int((7<<8)|250)); err != nil {
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
			t.Skip("mknod requires privileges")
		}
		t.Fatalf("mknod: %v", err)
	}
	_, err := ConvertOfflinePackage(context.Background(), key, "cubestor", "tpl-dst0000000000000001", "")
	require.ErrorContains(t, err, "non-regular")
}

func TestConvertOfflineRejectsUnsafeSourcePackages(t *testing.T) {
	ops, root, offlineRoot := newOfflineTestEnv(t)
	outsideRoot := filepath.Join(root, "outside")
	pkgID := "tpl-src0000000000000001"
	writeOfflineTestPackage(t, outsideRoot, offlineTestPackage{Key: pkgID})
	target := "tpl-dst0000000000000001"

	for _, tc := range []struct {
		name string
		key  string
	}{
		{name: "empty", key: ""},
		{name: "absolute", key: filepath.Join(outsideRoot, pkgID)},
		{name: "parent traversal", key: "../outside/" + pkgID},
		{name: "nested traversal", key: "cases/../outside/" + pkgID},
		{name: "dot segment", key: "./cases/" + pkgID},
		{name: "trailing slash", key: "cases/" + pkgID + "/"},
		{name: "backslash", key: `cases\` + pkgID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ConvertOfflinePackage(context.Background(), tc.key, "cubestor", target, "")
			require.Error(t, err)
			require.Empty(t, ops.imported)
		})
	}

	t.Run("symlink component", func(t *testing.T) {
		realDir := filepath.Join(offlineRoot, "real")
		writeOfflineTestPackage(t, realDir, offlineTestPackage{Key: pkgID})
		link := filepath.Join(offlineRoot, "link")
		require.NoError(t, os.Symlink(realDir, link))
		_, err := ConvertOfflinePackage(context.Background(), "link/"+pkgID, "cubestor", target, "")
		require.ErrorContains(t, err, "symlink")
		require.Empty(t, ops.imported)
	})

	t.Run("symlink package dir", func(t *testing.T) {
		realDir := filepath.Join(offlineRoot, "real2")
		realPkg, _ := writeOfflineTestPackage(t, realDir, offlineTestPackage{Key: pkgID})
		casesDir := filepath.Join(offlineRoot, "cases")
		require.NoError(t, os.MkdirAll(casesDir, 0o755))
		link := filepath.Join(casesDir, pkgID)
		require.NoError(t, os.Symlink(realPkg, link))
		_, err := ConvertOfflinePackage(context.Background(), "cases/"+pkgID, "cubestor", target, "")
		require.ErrorContains(t, err, "symlink")
		require.Empty(t, ops.imported)
	})

	t.Run("symlink root", func(t *testing.T) {
		realRoot := filepath.Join(root, "real-offline-root")
		writeOfflineTestPackage(t, realRoot, offlineTestPackage{Key: "cases/" + pkgID})
		linkRoot := filepath.Join(root, "link-offline-root")
		require.NoError(t, os.Symlink(realRoot, linkRoot))
		t.Setenv("CUBE_OFFLINE_SOURCE_ROOT", linkRoot)
		_, err := ConvertOfflinePackage(context.Background(), "cases/"+pkgID, "cubestor", target, "")
		require.ErrorContains(t, err, "symlink")
		require.Empty(t, ops.imported)
	})
}

func TestConvertOfflineTargetValidation(t *testing.T) {
	t.Run("target backend must be cubestor", func(t *testing.T) {
		ops, _, offlineRoot := newOfflineTestEnv(t)
		key := "cases/tpl-src0000000000000001"
		writeOfflineTestPackage(t, offlineRoot, offlineTestPackage{Key: key})
		for _, backend := range []string{"xfs", "jfs", ""} {
			_, err := ConvertOfflinePackage(context.Background(), key, backend, "tpl-dst0000000000000001", "")
			require.ErrorIs(t, err, ErrConvertUnsupportedBackend)
		}
		require.Empty(t, ops.imported)
	})

	t.Run("template target prefix", func(t *testing.T) {
		ops, _, offlineRoot := newOfflineTestEnv(t)
		key := "cases/tpl-src0000000000000001"
		writeOfflineTestPackage(t, offlineRoot, offlineTestPackage{Key: key})
		_, err := ConvertOfflinePackage(context.Background(), key, "cubestor", "snap-dst0000000000000001", "")
		require.ErrorContains(t, err, "tpl-")
		require.Empty(t, ops.imported)
	})

	t.Run("snapshot target prefix", func(t *testing.T) {
		ops, _, offlineRoot := newOfflineTestEnv(t)
		key := "cases/snap-src0000000000000001"
		writeOfflineTestPackage(t, offlineRoot, offlineTestPackage{Key: key, SourceKind: offlineSourceKindRuntimeSnapshot})
		_, err := ConvertOfflinePackage(context.Background(), key, "cubestor", "tpl-dst0000000000000001", "")
		require.ErrorContains(t, err, "snap-")
		require.Empty(t, ops.imported)
	})

	t.Run("target equals source", func(t *testing.T) {
		ops, _, offlineRoot := newOfflineTestEnv(t)
		key := "cases/tpl-src0000000000000001"
		writeOfflineTestPackage(t, offlineRoot, offlineTestPackage{Key: key})
		_, err := ConvertOfflinePackage(context.Background(), key, "cubestor", "tpl-src0000000000000001", "")
		require.ErrorContains(t, err, "must differ")
		require.Empty(t, ops.imported)
	})

	t.Run("unsafe target IDs", func(t *testing.T) {
		ops, _, offlineRoot := newOfflineTestEnv(t)
		key := "cases/tpl-src0000000000000001"
		writeOfflineTestPackage(t, offlineRoot, offlineTestPackage{Key: key})
		for _, target := range []string{"", "tpl-a/b", "../tpl-x"} {
			_, err := ConvertOfflinePackage(context.Background(), key, "cubestor", target, "")
			require.Error(t, err)
		}
		require.Empty(t, ops.imported)
	})

	t.Run("ConvertPackage recognizes offline source backend", func(t *testing.T) {
		ops, _, offlineRoot := newOfflineTestEnv(t)
		key := "cases/tpl-src0000000000000001"
		target := "tpl-dst0000000000000001"
		writeOfflineTestPackage(t, offlineRoot, offlineTestPackage{Key: key})
		got, err := ConvertPackage(context.Background(), "offline", key, "cubestor", target)
		require.NoError(t, err)
		require.Equal(t, target, got.SnapshotID)
		require.Equal(t, []string{cowTemplateRootfsName(target), cowTemplateMemoryName(target)}, ops.imported)
	})
}

func TestConvertOfflineVerifiesManifestSHA256(t *testing.T) {
	key := "cases/tpl-src0000000000000001"
	t.Run("matching", func(t *testing.T) {
		_, _, offlineRoot := newOfflineTestEnv(t)
		_, sha := writeOfflineTestPackage(t, offlineRoot, offlineTestPackage{Key: key})
		got, err := ConvertOfflinePackage(context.Background(), key, "cubestor", "tpl-dst0000000000000001", sha)
		require.NoError(t, err)
		require.Equal(t, "tpl-dst0000000000000001", got.SnapshotID)
		got, err = ConvertOfflinePackage(context.Background(), key, "cubestor", "tpl-dst0000000000000002", "sha256:"+strings.ToUpper(sha))
		require.NoError(t, err)
		require.Equal(t, "tpl-dst0000000000000002", got.SnapshotID)
	})
	t.Run("mismatch", func(t *testing.T) {
		ops, _, offlineRoot := newOfflineTestEnv(t)
		writeOfflineTestPackage(t, offlineRoot, offlineTestPackage{Key: key})
		_, err := ConvertOfflinePackage(context.Background(), key, "cubestor", "tpl-dst0000000000000001", strings.Repeat("0", 64))
		require.ErrorContains(t, err, "sha256 mismatch")
		require.Empty(t, ops.imported)
	})
	t.Run("invalid", func(t *testing.T) {
		ops, _, offlineRoot := newOfflineTestEnv(t)
		writeOfflineTestPackage(t, offlineRoot, offlineTestPackage{Key: key})
		_, err := ConvertOfflinePackage(context.Background(), key, "cubestor", "tpl-dst0000000000000001", "not-a-sha")
		require.ErrorContains(t, err, "invalid offline source manifest sha256")
		require.Empty(t, ops.imported)
	})
}

func TestOfflineSourceRootResolution(t *testing.T) {
	_, root := newConvertTestEnv(t)
	prev, had := os.LookupEnv("CUBE_OFFLINE_SOURCE_ROOT")
	t.Cleanup(func() {
		if had {
			_ = os.Setenv("CUBE_OFFLINE_SOURCE_ROOT", prev)
		} else {
			_ = os.Unsetenv("CUBE_OFFLINE_SOURCE_ROOT")
		}
	})
	require.NoError(t, os.Unsetenv("CUBE_OFFLINE_SOURCE_ROOT"))
	cfgRoot := filepath.Join(root, "cfg-offline")
	localStorage.config.Cow.Cubestor.OfflineSourceRoot = cfgRoot
	require.Equal(t, cfgRoot, offlineSourceRoot())
	envRoot := filepath.Join(root, "env-offline")
	require.NoError(t, os.Setenv("CUBE_OFFLINE_SOURCE_ROOT", envRoot))
	require.Equal(t, envRoot, offlineSourceRoot())
	require.NoError(t, os.Unsetenv("CUBE_OFFLINE_SOURCE_ROOT"))
	localStorage.config.Cow.Cubestor.OfflineSourceRoot = ""
	require.Equal(t, defaultOfflineSourceRoot, offlineSourceRoot())
}

func TestConvertOfflineUsesConfigRootWhenEnvUnset(t *testing.T) {
	ops, root := newConvertTestEnv(t)
	prev, had := os.LookupEnv("CUBE_OFFLINE_SOURCE_ROOT")
	t.Cleanup(func() {
		if had {
			_ = os.Setenv("CUBE_OFFLINE_SOURCE_ROOT", prev)
		} else {
			_ = os.Unsetenv("CUBE_OFFLINE_SOURCE_ROOT")
		}
	})
	require.NoError(t, os.Unsetenv("CUBE_OFFLINE_SOURCE_ROOT"))
	cfgRoot := filepath.Join(root, "cfg-offline")
	require.NoError(t, os.MkdirAll(cfgRoot, 0o755))
	localStorage.config.Cow.Cubestor.OfflineSourceRoot = cfgRoot
	key := "cases/tpl-src0000000000000001"
	target := "tpl-dst0000000000000001"
	writeOfflineTestPackage(t, cfgRoot, offlineTestPackage{Key: key})
	got, err := ConvertOfflinePackage(context.Background(), key, "cubestor", target, "")
	require.NoError(t, err)
	require.Equal(t, target, got.SnapshotID)
	require.Equal(t, []string{cowTemplateRootfsName(target), cowTemplateMemoryName(target)}, ops.imported)
}

func TestCopyMetaFilesRejectsSymlinkAndNonRegular(t *testing.T) {
	dir := t.TempDir()

	src := filepath.Join(dir, "src")
	require.NoError(t, os.MkdirAll(filepath.Join(src, "sub"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(src, "ok.txt"), []byte("ok"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(src, "sub", "nested.txt"), []byte("nested"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(src, snapshotCatalogFileName), []byte("{}"), 0o644))
	require.NoError(t, os.Symlink("ok.txt", filepath.Join(src, "leak.txt")))
	err := copyMetaFiles(context.Background(), src, filepath.Join(dir, "dst-symlink"))
	require.ErrorContains(t, err, "symlink")

	srcFIFO := filepath.Join(dir, "src-fifo")
	require.NoError(t, os.MkdirAll(srcFIFO, 0o755))
	require.NoError(t, syscall.Mkfifo(filepath.Join(srcFIFO, "fifo"), 0o600))
	err = copyMetaFiles(context.Background(), srcFIFO, filepath.Join(dir, "dst-fifo"))
	require.ErrorContains(t, err, "non-regular")

	srcOK := filepath.Join(dir, "src-ok")
	require.NoError(t, os.MkdirAll(filepath.Join(srcOK, "sub"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(srcOK, "ok.txt"), []byte("ok"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(srcOK, "sub", "nested.txt"), []byte("nested"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(srcOK, snapshotCatalogFileName), []byte("{}"), 0o644))
	dstOK := filepath.Join(dir, "dst-ok")
	require.NoError(t, copyMetaFiles(context.Background(), srcOK, dstOK))
	body, err := os.ReadFile(filepath.Join(dstOK, "ok.txt"))
	require.NoError(t, err)
	require.Equal(t, "ok", string(body))
	body, err = os.ReadFile(filepath.Join(dstOK, "sub", "nested.txt"))
	require.NoError(t, err)
	require.Equal(t, "nested", string(body))
	require.NoFileExists(t, filepath.Join(dstOK, snapshotCatalogFileName))

	srcDirLink := filepath.Join(dir, "src-dir-link")
	require.NoError(t, os.Symlink(srcOK, srcDirLink))
	err = copyMetaFiles(context.Background(), srcDirLink, filepath.Join(dir, "dst-dir-link"))
	require.Error(t, err)
}
