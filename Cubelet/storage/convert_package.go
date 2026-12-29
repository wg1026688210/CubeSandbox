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
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/tencentcloud/CubeSandbox/Cubelet/pkg/log"
	"github.com/tencentcloud/CubeSandbox/Cubelet/pkg/pathutil"
	"github.com/tencentcloud/CubeSandbox/Cubelet/storage/cow"
)

// ErrConvertSameBackend is returned when a package is asked to convert onto
// the backend it already uses.
var ErrConvertSameBackend = errors.New("source and target storage backend are the same")

// ErrConvertUnsupportedBackend rejects every direction except xfs → cubestor
// and juicefs → cubestor.
var ErrConvertUnsupportedBackend = errors.New("only xfs and juicefs can be converted to cubestor")

// ErrConvertInProgress reports that the same target ID is already being
// converted on this Cubelet. Callers must not start a second copy.
var ErrConvertInProgress = errors.New("conversion for this target id is already in progress")

// convertCleanupTimeout bounds cleanup of a failed or canceled conversion.
const convertCleanupTimeout = 60 * time.Second

// Offline source conversion reads a migration bundle case directory under the
// Cubelet offline source root instead of a live CoW backend package.
const (
	offlineSourceBackend             = "offline"
	offlineSourceKindTemplate        = "template"
	offlineSourceKindRuntimeSnapshot = "runtime_snapshot"
	offlineTargetKindTemplate        = "template"
	offlineTargetKindSnapshot        = "snapshot"
	offlineSourceManifestFileName    = "source.json"
	offlineRootfsFileName            = "rootfs.raw"
	offlineMemoryFileName            = "memory.raw"
	offlineVolumeAlignment           = 4096
	defaultOfflineSourceRoot         = "/data/cubelet/storage/cubestor/offline"
	maxOfflineSourceManifestBytes    = 1 << 20
	maxOfflineMetadataFileBytes      = 512 << 20
)

// OfflineSourceManifestSHA256Annotation carries the expected sha256 of the
// package source.json through ConvertRequest.shared_image_annotations.
const OfflineSourceManifestSHA256Annotation = "_cubemigrate_source_manifest_sha256"

var (
	offlineSpecDirRE          = regexp.MustCompile(`^[0-9]+C[0-9]+M$`)
	offlineRequiredComponents = []string{"cube-agent", "cube-image", "cube-kernel-scf", "cube-shim"}
)

// convertOps is the volume I/O used by ConvertPackage. Tests replace it.
type convertOps interface {
	resolveSource(ctx context.Context, backend, name, kind string) (path string, size uint64, err error)
	importVolume(ctx context.Context, srcPath, dstName, volumeType string) error
	deleteObject(ctx context.Context, name, kind string) error
}

type realConvertOps struct{}

var packageConvertOps convertOps = realConvertOps{}

func (realConvertOps) resolveSource(ctx context.Context, backend, name, kind string) (string, uint64, error) {
	store, err := localStorage.storeForBackend(backend)
	if err != nil {
		return "", 0, err
	}
	path, err := store.ResolveDevPath(ctx, name, kind)
	if err != nil {
		return "", 0, err
	}
	size, err := store.GetSizeBytes(ctx, name)
	if err != nil {
		return "", 0, err
	}
	return path, size, nil
}

func (realConvertOps) importVolume(ctx context.Context, srcPath, dstName, volumeType string) error {
	hs, err := requireHybridStore()
	if err != nil {
		return err
	}
	return hs.ImportVolume(ctx, srcPath, dstName, volumeType)
}

func (realConvertOps) deleteObject(ctx context.Context, name, kind string) error {
	hs, err := requireHybridStore()
	if err != nil {
		return err
	}
	return hs.DeleteByKind(ctx, name, kind)
}

// convertTargets tracks in-flight target IDs on this Cubelet.
var (
	convertTargetsMu sync.Mutex
	convertTargets   = map[string]struct{}{}
)

func acquireConvertTargetLock(targetID string) (func(), error) {
	convertTargetsMu.Lock()
	defer convertTargetsMu.Unlock()
	if _, busy := convertTargets[targetID]; busy {
		return nil, fmt.Errorf("%w: %s", ErrConvertInProgress, targetID)
	}
	convertTargets[targetID] = struct{}{}
	return func() {
		convertTargetsMu.Lock()
		delete(convertTargets, targetID)
		convertTargetsMu.Unlock()
	}, nil
}

// ConvertPackage copies one xfs or juicefs template or user-snapshot package
// onto cubestor under targetID via `cubestorcli import`. The source catalog
// and volumes are left intact. Pause packages are rejected.
func ConvertPackage(ctx context.Context, sourceBackend, sourceID, targetBackend, targetID string) (*SnapshotCatalogEntry, error) {
	if isOfflineSourceBackend(sourceBackend) {
		return convertOfflinePackage(ctx, sourceID, targetBackend, targetID, "")
	}
	srcBackend, dstBackend, err := convertiblePair(sourceBackend, targetBackend)
	if err != nil {
		return nil, err
	}
	sourceID = strings.TrimSpace(sourceID)
	targetID = strings.TrimSpace(targetID)
	if sourceID == "" || targetID == "" {
		return nil, errors.New("source_id and target_id are required")
	}
	if err := pathutil.ValidateSafeID(sourceID); err != nil {
		return nil, fmt.Errorf("invalid source_id: %w", err)
	}
	if err := pathutil.ValidateSafeID(targetID); err != nil {
		return nil, fmt.Errorf("invalid target_id: %w", err)
	}
	if sourceID == targetID {
		return nil, errors.New("target_id must differ from source_id")
	}
	release, err := acquireConvertTargetLock(targetID)
	if err != nil {
		return nil, err
	}
	defer release()

	// Reuse a previous attempt's complete, published cubestor package.
	existing, err := GetLocalSnapshotFor(ctx, dstBackend, targetID)
	if err != nil && !errors.Is(err, ErrSnapshotCatalogNotFound) {
		return nil, err
	}
	if existing != nil {
		complete, err := convertedPackageComplete(ctx, existing)
		if err != nil {
			return nil, fmt.Errorf("check converted package %s: %w", targetID, err)
		}
		if complete {
			return existing, nil
		}
	}

	src, err := GetLocalSnapshotFor(ctx, srcBackend, sourceID)
	if err != nil {
		return nil, err
	}
	if src.Kind == CatalogKindPauseSnapshot {
		return nil, errors.New("pause snapshots cannot be converted")
	}
	if strings.TrimSpace(src.RootfsVol) == "" {
		return nil, errors.New("source catalog has no rootfs volume")
	}

	// Clean any incomplete leftovers of this target ID before restarting.
	cleanupCtx, cancelCleanup := context.WithTimeout(context.WithoutCancel(ctx), convertCleanupTimeout)
	err = discardConvertedTarget(cleanupCtx, targetID, existing != nil)
	cancelCleanup()
	if err != nil {
		return nil, fmt.Errorf("clean previous conversion of %s: %w", targetID, err)
	}

	home := SnapshotHome(dstBackend, SnapshotKindNormal, targetID)
	stageHome := home + ".converting"
	if err := EnsureSnapshotPackage(dstBackend, stageHome); err != nil {
		return nil, err
	}
	meta := filepath.Join(stageHome, SnapshotMetadataDir)
	if err := copyMetaFiles(ctx, src.MetaDir, meta); err != nil {
		_ = os.RemoveAll(stageHome)
		return nil, err
	}

	kind := normalizedConvertKind(src.Kind, targetID)
	volumeType := CubestorVolumeTypeSnapshot
	if kind == CatalogKindTemplate {
		volumeType = CubestorVolumeTypeTemplate
	}

	// Only roll back volumes created by this attempt.
	var imported []string
	renamed, published := false, false
	defer func() {
		if !published {
			cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), convertCleanupTimeout)
			defer cancel()
			_ = removeConvertedObjects(cleanupCtx, targetID, renamed, imported...)
		}
	}()
	rootfsName := cowTemplateRootfsName(targetID)
	rootfsSize, err := importObject(ctx, srcBackend, src.RootfsVol, catalogKindOrSnapshot(src.RootfsKind), rootfsName, volumeType, &imported)
	if err != nil {
		return nil, fmt.Errorf("convert rootfs: %w", err)
	}

	memoryName := ""
	memoryKind := ""
	if strings.TrimSpace(src.MemoryVol) != "" {
		memoryName = cowTemplateMemoryName(targetID)
		if _, err := importObject(ctx, srcBackend, src.MemoryVol, catalogKindOrSnapshot(src.MemoryKind), memoryName, volumeType, &imported); err != nil {
			return nil, fmt.Errorf("convert memory: %w", err)
		}
		memoryKind = cowKindVolume
	}

	rootfsSizeBytes := src.RootfsSizeBytes
	if rootfsSizeBytes == 0 {
		rootfsSizeBytes = rootfsSize
	}
	entry := &SnapshotCatalogEntry{
		SnapshotID:        targetID,
		InstanceType:      src.InstanceType,
		SpecDir:           src.SpecDir,
		SnapshotPath:      home,
		MetaDir:           filepath.Join(home, SnapshotMetadataDir),
		RootfsVol:         rootfsName,
		RootfsKind:        cowKindVolume,
		MemoryVol:         memoryName,
		MemoryKind:        memoryKind,
		RootfsSizeBytes:   rootfsSizeBytes,
		ComponentVersions: maps.Clone(src.ComponentVersions),
		EnvdInitHash:      src.EnvdInitHash,
		Kind:              kind,
		Backend:           dstBackend,
	}

	if err := EnsureShimSpecDirLink(stageHome, entry.SpecDir); err != nil {
		return nil, err
	}
	if err := persistSnapshotCatalogFile(dstBackend, entry, meta, stageHome); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := os.Rename(stageHome, home); err != nil {
		return nil, fmt.Errorf("publish converted package %s: %w", targetID, err)
	}
	renamed = true
	cacheSnapshotCatalog(dstBackend, entry)
	if err := publishCubestorMetadata(ctx, targetID); err != nil {
		return nil, err
	}
	published = true
	return entry, nil
}

func normalizedConvertKind(kind, targetID string) string {
	if kind != "" {
		return kind
	}
	if strings.HasPrefix(targetID, "tpl-") {
		return CatalogKindTemplate
	}
	return CatalogKindRuntimeSnapshot
}

func convertedPackageComplete(ctx context.Context, entry *SnapshotCatalogEntry) (bool, error) {
	if strings.TrimSpace(entry.RootfsVol) == "" || entry.MetaDir == "" || strings.HasSuffix(entry.SnapshotPath, ".converting") {
		return false, nil
	}
	if _, err := os.Stat(filepath.Join(entry.MetaDir, snapshotCatalogFileName)); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	// Reuse the publisher's shared FULL checks, including memory when present.
	hs, err := requireHybridStore()
	if err != nil {
		return false, err
	}
	names, err := cubestorPackageObjectNames(ctx, entry.SnapshotID)
	if err != nil {
		return false, err
	}
	return hs.getPublisher().alreadyPublished(ctx, entry.SnapshotID, names)
}

func discardConvertedTarget(ctx context.Context, targetID string, hasCatalog bool) error {
	home := SnapshotHome(cow.BackendCubestor, SnapshotKindNormal, targetID)
	// A matching volume name alone does not identify a previous conversion.
	if !hasCatalog {
		if _, err := os.Stat(home + ".converting"); errors.Is(err, os.ErrNotExist) {
			return nil
		} else if err != nil {
			return err
		}
	}
	return removeConvertedObjects(ctx, targetID, hasCatalog, cowTemplateRootfsName(targetID), cowTemplateMemoryName(targetID))
}

func removeConvertedObjects(ctx context.Context, targetID string, hasCatalog bool, names ...string) error {
	// Keep the catalog or staging directory until every volume is gone.
	for _, name := range names {
		if err := packageConvertOps.deleteObject(ctx, name, cowKindVolume); err != nil {
			return err
		}
	}
	if hasCatalog {
		if err := RemoveCubestorSnapshotMetadata(targetID); err != nil {
			return err
		}
	}
	return os.RemoveAll(SnapshotHome(cow.BackendCubestor, SnapshotKindNormal, targetID) + ".converting")
}

func convertiblePair(sourceBackend, targetBackend string) (string, string, error) {
	src, err := cow.NormalizeBackend(sourceBackend)
	if err != nil {
		return "", "", err
	}
	dst, err := cow.NormalizeBackend(targetBackend)
	if err != nil {
		return "", "", err
	}
	if src == dst {
		return "", "", ErrConvertSameBackend
	}
	if dst == cow.BackendCubestor && (src == cow.BackendXFS || src == cow.BackendJFS) {
		return src, dst, nil
	}
	return "", "", fmt.Errorf("%w: %s -> %s", ErrConvertUnsupportedBackend, src, dst)
}

func isOfflineSourceBackend(raw string) bool {
	return strings.EqualFold(strings.TrimSpace(raw), offlineSourceBackend)
}

// ConvertOfflinePackage imports one migration bundle case under the offline
// source root onto cubestor under targetID. manifestSHA256, when non-empty,
// must equal the sha256 of the package's source.json bytes.
func ConvertOfflinePackage(ctx context.Context, sourcePackage, targetBackend, targetID, manifestSHA256 string) (*SnapshotCatalogEntry, error) {
	return convertOfflinePackage(ctx, sourcePackage, targetBackend, targetID, manifestSHA256)
}

type offlineSourceManifest struct {
	SchemaVersion     int               `json:"schema_version"`
	SourceID          string            `json:"source_id"`
	SourceKind        string            `json:"source_kind"`
	TargetKind        string            `json:"target_kind"`
	InstanceType      string            `json:"instance_type"`
	SpecDir           string            `json:"spec_dir"`
	Mode              string            `json:"mode"`
	RootfsSizeBytes   uint64            `json:"rootfs_size_bytes"`
	MemorySizeBytes   uint64            `json:"memory_size_bytes"`
	ComponentVersions map[string]string `json:"component_versions"`
	EnvdInitHash      string            `json:"envd_init_hash"`
	Fsck              struct {
		Rootfs        string `json:"rootfs"`
		Lossy         bool   `json:"lossy,omitempty"`
		AcceptedLossy bool   `json:"accepted_lossy,omitempty"`
	} `json:"fsck"`
}

func convertOfflinePackage(ctx context.Context, sourcePackage, targetBackend, targetID, manifestSHA256 string) (*SnapshotCatalogEntry, error) {
	dstBackend, err := normalizeOfflineTargetBackend(targetBackend)
	if err != nil {
		return nil, err
	}
	targetID = strings.TrimSpace(targetID)
	if targetID == "" {
		return nil, errors.New("target_id is required")
	}
	if err := pathutil.ValidateSafeID(targetID); err != nil {
		return nil, fmt.Errorf("invalid target_id: %w", err)
	}
	release, err := acquireConvertTargetLock(targetID)
	if err != nil {
		return nil, err
	}
	defer release()

	// Reuse a previous attempt's complete, published package before touching
	// the source bundle (it may already be gone on retries).
	existing, err := GetLocalSnapshotFor(ctx, dstBackend, targetID)
	if err != nil && !errors.Is(err, ErrSnapshotCatalogNotFound) {
		return nil, err
	}
	if existing != nil {
		complete, err := convertedPackageComplete(ctx, existing)
		if err != nil {
			return nil, fmt.Errorf("check converted package %s: %w", targetID, err)
		}
		if complete {
			if err := validateOfflineTargetPrefix(targetID, existing.Kind); err != nil {
				return nil, err
			}
			return existing, nil
		}
	}

	pkgDir, err := resolveOfflinePackageDir(sourcePackage)
	if err != nil {
		return nil, err
	}
	home := SnapshotHome(dstBackend, SnapshotKindNormal, targetID)
	stageHome := home + ".converting"
	if isPathWithinRoot(pkgDir, home) || isPathWithinRoot(pkgDir, stageHome) || isPathWithinRoot(home, pkgDir) {
		return nil, errors.New("offline source package must be separate from the conversion target")
	}

	manifest, err := loadOfflineSourceManifest(pkgDir, manifestSHA256)
	if err != nil {
		return nil, err
	}
	kind, err := validateOfflineSourceManifest(manifest, pkgDir)
	if err != nil {
		return nil, err
	}
	if manifest.Fsck.Lossy && manifest.Fsck.AcceptedLossy {
		log.G(ctx).Warnf("offline convert %s: accepting lossy repaired rootfs (possible data loss)", manifest.SourceID)
	}
	if strings.TrimSpace(manifest.SourceID) == targetID {
		return nil, errors.New("target_id must differ from source_id")
	}
	if err := validateOfflineTargetPrefix(targetID, kind); err != nil {
		return nil, err
	}
	if err := validateOfflineRawFile(filepath.Join(pkgDir, offlineRootfsFileName), manifest.RootfsSizeBytes); err != nil {
		return nil, err
	}
	if err := validateOfflineRawFile(filepath.Join(pkgDir, offlineMemoryFileName), manifest.MemorySizeBytes); err != nil {
		return nil, err
	}
	metaSrc := filepath.Join(pkgDir, SnapshotMetadataDir)
	if err := validateOfflineMetadataTree(metaSrc); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// Clean any incomplete leftovers of this target ID before restarting.
	cleanupCtx, cancelCleanup := context.WithTimeout(context.WithoutCancel(ctx), convertCleanupTimeout)
	err = discardConvertedTarget(cleanupCtx, targetID, existing != nil)
	cancelCleanup()
	if err != nil {
		return nil, fmt.Errorf("clean previous conversion of %s: %w", targetID, err)
	}

	if err := EnsureSnapshotPackage(dstBackend, stageHome); err != nil {
		return nil, err
	}
	meta := filepath.Join(stageHome, SnapshotMetadataDir)
	if err := copyMetaFiles(ctx, metaSrc, meta); err != nil {
		_ = os.RemoveAll(stageHome)
		return nil, err
	}

	volumeType := CubestorVolumeTypeSnapshot
	if kind == CatalogKindTemplate {
		volumeType = CubestorVolumeTypeTemplate
	}

	// Only roll back volumes created by this attempt.
	var imported []string
	renamed, published := false, false
	defer func() {
		if !published {
			cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), convertCleanupTimeout)
			defer cancel()
			_ = removeConvertedObjects(cleanupCtx, targetID, renamed, imported...)
		}
	}()
	rootfsName := cowTemplateRootfsName(targetID)
	if err := importOfflineVolume(ctx, filepath.Join(pkgDir, offlineRootfsFileName), rootfsName, volumeType, &imported); err != nil {
		return nil, fmt.Errorf("convert rootfs: %w", err)
	}
	memoryName := cowTemplateMemoryName(targetID)
	if err := importOfflineVolume(ctx, filepath.Join(pkgDir, offlineMemoryFileName), memoryName, volumeType, &imported); err != nil {
		return nil, fmt.Errorf("convert memory: %w", err)
	}

	entry := &SnapshotCatalogEntry{
		SnapshotID:        targetID,
		InstanceType:      manifest.InstanceType,
		SpecDir:           manifest.SpecDir,
		SnapshotPath:      home,
		MetaDir:           filepath.Join(home, SnapshotMetadataDir),
		RootfsVol:         rootfsName,
		RootfsKind:        cowKindVolume,
		MemoryVol:         memoryName,
		MemoryKind:        cowKindVolume,
		RootfsSizeBytes:   manifest.RootfsSizeBytes,
		ComponentVersions: maps.Clone(manifest.ComponentVersions),
		EnvdInitHash:      manifest.EnvdInitHash,
		Kind:              kind,
		Backend:           dstBackend,
	}

	if err := EnsureShimSpecDirLink(stageHome, entry.SpecDir); err != nil {
		return nil, err
	}
	if err := persistSnapshotCatalogFile(dstBackend, entry, meta, stageHome); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := os.Rename(stageHome, home); err != nil {
		return nil, fmt.Errorf("publish converted package %s: %w", targetID, err)
	}
	renamed = true
	cacheSnapshotCatalog(dstBackend, entry)
	if err := publishCubestorMetadata(ctx, targetID); err != nil {
		return nil, err
	}
	published = true
	return entry, nil
}

func normalizeOfflineTargetBackend(targetBackend string) (string, error) {
	dst, err := cow.NormalizeBackend(targetBackend)
	if err != nil {
		return "", err
	}
	if dst != cow.BackendCubestor {
		return "", fmt.Errorf("%w: offline -> %s", ErrConvertUnsupportedBackend, dst)
	}
	return dst, nil
}

func validateOfflineTargetPrefix(targetID, kind string) error {
	switch kind {
	case CatalogKindTemplate:
		if !strings.HasPrefix(targetID, "tpl-") {
			return fmt.Errorf("template target_id %q must start with tpl-", targetID)
		}
	case CatalogKindRuntimeSnapshot, "":
		if !strings.HasPrefix(targetID, "snap-") {
			return fmt.Errorf("snapshot target_id %q must start with snap-", targetID)
		}
	default:
		return fmt.Errorf("offline target kind %q is unsupported", kind)
	}
	return nil
}

func offlineSourceRoot() string {
	if root := strings.TrimSpace(os.Getenv("CUBE_OFFLINE_SOURCE_ROOT")); root != "" {
		return root
	}
	if localStorage != nil && localStorage.config != nil {
		if root := strings.TrimSpace(localStorage.config.Cow.Cubestor.OfflineSourceRoot); root != "" {
			return root
		}
	}
	return defaultOfflineSourceRoot
}

func resolveOfflinePackageDir(sourcePackage string) (string, error) {
	key := strings.TrimSpace(sourcePackage)
	if key == "" {
		return "", errors.New("source_package is required")
	}
	if strings.ContainsRune(key, 0) || strings.ContainsRune(key, '\\') {
		return "", fmt.Errorf("invalid source_package %q", sourcePackage)
	}
	if filepath.IsAbs(key) || strings.HasPrefix(key, "/") {
		return "", fmt.Errorf("source_package %q must be relative to the offline source root", sourcePackage)
	}
	root := offlineSourceRoot()
	if !filepath.IsAbs(root) {
		abs, err := filepath.Abs(root)
		if err != nil {
			return "", fmt.Errorf("resolve offline source root %q: %w", root, err)
		}
		root = abs
	}
	root = filepath.Clean(root)
	rootInfo, err := os.Lstat(root)
	if err != nil {
		return "", fmt.Errorf("offline source root %s: %w", root, err)
	}
	if rootInfo.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("offline source root %s must not be a symlink", root)
	}
	if !rootInfo.IsDir() {
		return "", fmt.Errorf("offline source root %s is not a directory", root)
	}
	current := root
	for _, segment := range strings.Split(key, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return "", fmt.Errorf("invalid source_package %q", sourcePackage)
		}
		next := filepath.Join(current, segment)
		info, err := os.Lstat(next)
		if err != nil {
			return "", fmt.Errorf("offline source package %q: %w", sourcePackage, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("offline source package %q contains symlink", sourcePackage)
		}
		if !info.IsDir() {
			return "", fmt.Errorf("offline source package %q is not a directory", sourcePackage)
		}
		current = next
	}
	rel, err := filepath.Rel(root, current)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", fmt.Errorf("offline source package %q escapes the offline source root", sourcePackage)
	}
	return current, nil
}

func loadOfflineSourceManifest(pkgDir, manifestSHA256 string) (*offlineSourceManifest, error) {
	wantSHA, err := parseOfflineManifestSHA(manifestSHA256)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(pkgDir, offlineSourceManifestFileName)
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("offline source.json: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, errors.New("offline source.json must be a regular file")
	}
	if info.Size() <= 0 || info.Size() > maxOfflineSourceManifestBytes {
		return nil, fmt.Errorf("offline source.json size %d out of range", info.Size())
	}
	body, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if wantSHA != "" {
		sum := sha256.Sum256(body)
		if got := hex.EncodeToString(sum[:]); !strings.EqualFold(got, wantSHA) {
			return nil, fmt.Errorf("offline source.json sha256 mismatch: want %s got %s", wantSHA, got)
		}
	}
	var manifest offlineSourceManifest
	if err := json.Unmarshal(body, &manifest); err != nil {
		return nil, fmt.Errorf("parse offline source.json: %w", err)
	}
	return &manifest, nil
}

func parseOfflineManifestSHA(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	raw = strings.TrimPrefix(strings.ToLower(raw), "sha256:")
	decoded, err := hex.DecodeString(raw)
	if err != nil || len(decoded) != sha256.Size {
		return "", fmt.Errorf("invalid offline source manifest sha256 %q", raw)
	}
	return raw, nil
}

func validateOfflineSourceManifest(manifest *offlineSourceManifest, pkgDir string) (string, error) {
	if manifest.SchemaVersion != 1 {
		return "", fmt.Errorf("offline source.json schema_version %d is unsupported", manifest.SchemaVersion)
	}
	manifest.SourceID = strings.TrimSpace(manifest.SourceID)
	manifest.SourceKind = strings.ToLower(strings.TrimSpace(manifest.SourceKind))
	manifest.TargetKind = strings.ToLower(strings.TrimSpace(manifest.TargetKind))
	manifest.InstanceType = strings.TrimSpace(manifest.InstanceType)
	manifest.SpecDir = strings.TrimSpace(manifest.SpecDir)
	manifest.Mode = strings.ToLower(strings.TrimSpace(manifest.Mode))
	if manifest.SourceKind == "pause_snapshot" || manifest.SourceKind == "pause" ||
		manifest.TargetKind == "pause_snapshot" || manifest.TargetKind == "pause" {
		return "", errors.New("pause snapshots cannot be converted")
	}
	var kind, wantTargetKind string
	switch manifest.SourceKind {
	case offlineSourceKindTemplate:
		kind, wantTargetKind = CatalogKindTemplate, offlineTargetKindTemplate
	case offlineSourceKindRuntimeSnapshot:
		kind, wantTargetKind = CatalogKindRuntimeSnapshot, offlineTargetKindSnapshot
	default:
		return "", fmt.Errorf("unsupported offline source_kind %q", manifest.SourceKind)
	}
	if manifest.TargetKind != wantTargetKind {
		return "", fmt.Errorf("offline target_kind %q does not match source_kind %q", manifest.TargetKind, manifest.SourceKind)
	}
	if manifest.Mode != "full" {
		return "", fmt.Errorf("offline source mode %q is not full", manifest.Mode)
	}
	fsckRootfs := strings.ToLower(strings.TrimSpace(manifest.Fsck.Rootfs))
	if fsckRootfs != "clean" && fsckRootfs != "repaired" {
		return "", fmt.Errorf("offline source fsck.rootfs %q is not clean or repaired", manifest.Fsck.Rootfs)
	}
	if manifest.Fsck.Lossy && !manifest.Fsck.AcceptedLossy {
		return "", errors.New("offline source fsck repair is lossy (possible data loss) and accepted_lossy is not true; rebuild the source or re-export with --accept-lossy-repair")
	}
	if manifest.Fsck.AcceptedLossy && !manifest.Fsck.Lossy {
		return "", errors.New("offline source fsck accepted_lossy=true requires lossy=true")
	}
	if err := validateOfflineComponents(manifest.ComponentVersions); err != nil {
		return "", err
	}
	if manifest.SourceID == "" {
		return "", errors.New("offline source.json source_id is required")
	}
	if err := pathutil.ValidateSafeID(manifest.SourceID); err != nil {
		return "", fmt.Errorf("invalid offline source_id: %w", err)
	}
	if base := filepath.Base(pkgDir); manifest.SourceID != base {
		return "", fmt.Errorf("offline source_id %q does not match package directory %q", manifest.SourceID, base)
	}
	if manifest.InstanceType == "" {
		return "", errors.New("offline source.json instance_type is required")
	}
	if !offlineSpecDirRE.MatchString(manifest.SpecDir) {
		return "", fmt.Errorf("offline source.json spec_dir %q is invalid", manifest.SpecDir)
	}
	if err := validateOfflineManifestSize("rootfs_size_bytes", manifest.RootfsSizeBytes); err != nil {
		return "", err
	}
	if err := validateOfflineManifestSize("memory_size_bytes", manifest.MemorySizeBytes); err != nil {
		return "", err
	}
	return kind, nil
}

func validateOfflineComponents(versions map[string]string) error {
	if len(versions) == 0 {
		return errors.New("offline source.json component_versions is required")
	}
	for _, name := range offlineRequiredComponents {
		value, ok := versions[name]
		if !ok || strings.TrimSpace(value) == "" {
			return fmt.Errorf("offline source.json component_versions missing %s", name)
		}
		versions[name] = strings.TrimSpace(value)
	}
	return nil
}

func validateOfflineManifestSize(field string, size uint64) error {
	if size == 0 {
		return fmt.Errorf("offline source.json %s must be positive", field)
	}
	if size%offlineVolumeAlignment != 0 {
		return fmt.Errorf("offline source.json %s %d is not 4096-byte aligned", field, size)
	}
	return nil
}

func validateOfflineRawFile(path string, wantSize uint64) error {
	name := filepath.Base(path)
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("offline %s: %w", name, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("offline %s must be a regular file", name)
	}
	if info.Size() <= 0 {
		return fmt.Errorf("offline %s is empty", name)
	}
	if info.Size()%offlineVolumeAlignment != 0 {
		return fmt.Errorf("offline %s size %d is not 4096-byte aligned", name, info.Size())
	}
	if uint64(info.Size()) != wantSize {
		return fmt.Errorf("offline %s size %d does not match source.json %d", name, info.Size(), wantSize)
	}
	return nil
}

func validateOfflineMetadataTree(metaDir string) error {
	info, err := os.Lstat(metaDir)
	if err != nil {
		return fmt.Errorf("offline metadata: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return errors.New("offline metadata must not be a symlink")
	}
	if !info.IsDir() {
		return errors.New("offline metadata must be a directory")
	}
	if err := walkOfflineMetadataTree(metaDir); err != nil {
		return err
	}
	for _, rel := range []string{"metadata.json", "snapshot/config.json", "snapshot/state.json"} {
		path := filepath.Join(metaDir, filepath.FromSlash(rel))
		fileInfo, err := os.Lstat(path)
		if err != nil {
			return fmt.Errorf("offline metadata missing %s: %w", rel, err)
		}
		if fileInfo.Mode()&os.ModeSymlink != 0 || !fileInfo.Mode().IsRegular() {
			return fmt.Errorf("offline metadata %s must be a regular file", rel)
		}
		if fileInfo.Size() <= 0 {
			return fmt.Errorf("offline metadata %s is empty", rel)
		}
		if err := validateOfflineJSONObject(path); err != nil {
			return fmt.Errorf("offline metadata %s: %w", rel, err)
		}
	}
	return nil
}

func walkOfflineMetadataTree(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		path := filepath.Join(dir, entry.Name())
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		mode := info.Mode()
		if mode&os.ModeSymlink != 0 {
			return fmt.Errorf("offline metadata contains symlink %s", path)
		}
		if mode.IsDir() {
			if err := walkOfflineMetadataTree(path); err != nil {
				return err
			}
			continue
		}
		if !mode.IsRegular() {
			return fmt.Errorf("offline metadata contains non-regular file %s (%s)", path, mode.Type())
		}
		if info.Size() > maxOfflineMetadataFileBytes {
			return fmt.Errorf("offline metadata file %s exceeds %d bytes", path, maxOfflineMetadataFileBytes)
		}
	}
	return nil
}

func validateOfflineJSONObject(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return errors.New("not a JSON object")
	}
	depth := 1
	for depth > 0 {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		if delim, ok := tok.(json.Delim); ok && (delim == '{' || delim == '[' || delim == '}' || delim == ']') {
			if delim == '{' || delim == '[' {
				depth++
			} else {
				depth--
			}
		}
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("trailing data after JSON object")
		}
		return err
	}
	return nil
}

func importOfflineVolume(ctx context.Context, srcPath, dstName, volumeType string, imported *[]string) error {
	err := packageConvertOps.importVolume(ctx, srcPath, dstName, volumeType)
	if err == nil || (ctx.Err() != nil && !isCubestorImportConflictError(err)) {
		*imported = append(*imported, dstName)
	}
	return err
}

func catalogKindOrSnapshot(kind string) string {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case cowKindVolume:
		return cowKindVolume
	default:
		return cowKindSnapshot
	}
}

func importObject(ctx context.Context, srcBackend, srcName, srcKind, dstName, volumeType string, imported *[]string) (uint64, error) {
	srcPath, size, err := packageConvertOps.resolveSource(ctx, srcBackend, srcName, srcKind)
	if err != nil {
		return 0, err
	}
	if size == 0 {
		return 0, fmt.Errorf("object %s is empty", srcName)
	}
	err = packageConvertOps.importVolume(ctx, srcPath, dstName, volumeType)
	if err == nil || (ctx.Err() != nil && !isCubestorImportConflictError(err)) {
		*imported = append(*imported, dstName)
	}
	if err != nil {
		return 0, err
	}
	return size, nil
}

func copyMetaFiles(ctx context.Context, srcDir, dstDir string) error {
	srcDir = strings.TrimSpace(srcDir)
	if srcDir == "" {
		return errors.New("source metadata directory is empty")
	}
	info, err := os.Lstat(srcDir)
	if err != nil {
		return fmt.Errorf("stat source metadata dir %s: %w", srcDir, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("source metadata path %s is not a directory", srcDir)
	}
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return err
	}
	return copyDirSkipCatalog(ctx, srcDir, dstDir)
}

func copyDirSkipCatalog(ctx context.Context, srcDir, dstDir string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	entries, err := os.ReadDir(srcDir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		src := filepath.Join(srcDir, entry.Name())
		info, err := os.Lstat(src)
		if err != nil {
			return err
		}
		mode := info.Mode()
		if mode&os.ModeSymlink != 0 {
			return fmt.Errorf("source metadata contains symlink %s", src)
		}
		dst := filepath.Join(dstDir, entry.Name())
		if mode.IsDir() {
			if err := os.MkdirAll(dst, 0o755); err != nil {
				return err
			}
			if err := copyDirSkipCatalog(ctx, src, dst); err != nil {
				return err
			}
			continue
		}
		if !mode.IsRegular() {
			return fmt.Errorf("source metadata contains non-regular file %s", src)
		}
		if entry.Name() == snapshotCatalogFileName {
			continue
		}
		if err := copyRegularFile(ctx, src, dst); err != nil {
			return err
		}
	}
	return nil
}

func copyRegularFile(ctx context.Context, src, dst string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	info, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("source metadata contains non-regular file %s", src)
	}
	fd, err := syscall.Open(src, syscall.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	in := os.NewFile(uintptr(fd), src)
	if in == nil {
		_ = syscall.Close(fd)
		return fmt.Errorf("open %s", src)
	}
	defer in.Close()
	openedInfo, err := in.Stat()
	if err != nil {
		return err
	}
	if !openedInfo.Mode().IsRegular() {
		return fmt.Errorf("source metadata contains non-regular file %s", src)
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	buf := make([]byte, 1<<20)
	for {
		if err := ctx.Err(); err != nil {
			_ = out.Close()
			return err
		}
		readN, readErr := in.Read(buf)
		if readN > 0 {
			if _, err := out.Write(buf[:readN]); err != nil {
				_ = out.Close()
				return err
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			_ = out.Close()
			return readErr
		}
	}
	return out.Close()
}
