/*
Copyright 2026 The cert-manager Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package target

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/json"
	"k8s.io/apimachinery/pkg/util/sets"
	coreapplyconfig "k8s.io/client-go/applyconfigurations/core/v1"
	metav1applyconfig "k8s.io/client-go/applyconfigurations/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	trustapi "github.com/cert-manager/trust-manager/pkg/apis/trust/v1alpha1"
	trustmanagerapi "github.com/cert-manager/trust-manager/pkg/apis/trustmanager/v1alpha2"
	"github.com/cert-manager/trust-manager/pkg/bundle/internal/source"
	"github.com/cert-manager/trust-manager/pkg/bundle/internal/ssa_client"
	"github.com/cert-manager/trust-manager/pkg/bundle/internal/truststore"
	"github.com/cert-manager/trust-manager/pkg/util"
)

// ClusterBundleReconciler applies ClusterBundle targets owned by trust-manager.io/v1alpha2.
type ClusterBundleReconciler struct {
	Client                 client.Client
	Cache                  client.Reader
	PatchResourceOverwrite func(ctx context.Context, obj any) error
}

// ApplyClusterBundleTarget applies resolved bundle data to a ConfigMap or Secret target.
func (r *ClusterBundleReconciler) ApplyClusterBundleTarget(
	ctx context.Context,
	target Resource,
	bundle *trustmanagerapi.ClusterBundle,
	resolvedBundle source.BundleData,
) (bool, error) {
	switch target.Kind {
	case KindConfigMap:
		return r.applyClusterBundleConfigMap(ctx, target, bundle, resolvedBundle)
	case KindSecret:
		return r.applyClusterBundleSecret(ctx, target, bundle, resolvedBundle)
	default:
		return false, fmt.Errorf("don't know how to apply target of kind: %s", target.Kind)
	}
}

// CleanupClusterBundleTarget removes managed ownership from a target that is no longer selected.
func (r *ClusterBundleReconciler) CleanupClusterBundleTarget(
	ctx context.Context,
	target Resource,
	bundle *trustmanagerapi.ClusterBundle,
) (bool, error) {
	switch target.Kind {
	case KindConfigMap:
		patch := prepareClusterBundleTargetPatch(coreapplyconfig.ConfigMap(target.Name, target.Namespace), bundle)
		configMap, err := r.patchClusterBundleConfigMap(ctx, patch)
		if err != nil {
			return false, fmt.Errorf("failed to patch %s %s: %w", target.Kind, target.NamespacedName, err)
		}
		if configMap != nil && len(configMap.Data) == 0 && len(configMap.BinaryData) == 0 {
			return true, client.IgnoreNotFound(r.Client.Delete(ctx, configMap))
		}
		return false, nil
	case KindSecret:
		patch := prepareClusterBundleTargetPatch(coreapplyconfig.Secret(target.Name, target.Namespace), bundle)
		secret, err := r.patchClusterBundleSecret(ctx, patch)
		if err != nil {
			return false, fmt.Errorf("failed to patch %s %s: %w", target.Kind, target.NamespacedName, err)
		}
		if secret != nil && len(secret.Data) == 0 {
			return true, client.IgnoreNotFound(r.Client.Delete(ctx, secret))
		}
		return false, nil
	default:
		return false, fmt.Errorf("don't know how to cleanup target of kind: %s", target.Kind)
	}
}

func (r *ClusterBundleReconciler) applyClusterBundleConfigMap(
	ctx context.Context,
	target Resource,
	bundle *trustmanagerapi.ClusterBundle,
	resolvedBundle source.BundleData,
) (bool, error) {
	if bundle.Spec.Target.ConfigMap == nil {
		return false, fmt.Errorf("target not defined")
	}

	targetObj := &metav1.PartialObjectMetadata{
		TypeMeta: metav1.TypeMeta{Kind: string(target.Kind), APIVersion: "v1"},
	}
	err := r.Cache.Get(ctx, target.NamespacedName, targetObj)
	if err != nil && !apierrors.IsNotFound(err) {
		return false, fmt.Errorf("failed to get %s %s: %w", target.Kind, target.NamespacedName, err)
	}

	stringData, binaryData, err := clusterBundleTargetData(resolvedBundle.CertPool, bundle.Spec.Target.ConfigMap.Data)
	if err != nil {
		return false, err
	}
	bundleHash := ClusterBundleTargetHash(resolvedBundle.CertPool.PEM(), bundle.Spec.Target.ConfigMap)

	if !apierrors.IsNotFound(err) {
		needsUpdate, updateErr := r.clusterBundleNeedsUpdate(targetObj, bundle, bundleHash, bundle.Spec.Target.ConfigMap)
		if updateErr != nil {
			return false, updateErr
		}
		if !needsUpdate {
			return false, nil
		}
	}

	patch := prepareClusterBundleTargetPatch(coreapplyconfig.ConfigMap(target.Name, target.Namespace), bundle).
		WithAnnotations(bundle.Spec.Target.ConfigMap.GetAnnotations()).
		WithAnnotations(map[string]string{
			trustmanagerapi.BundleHashAnnotationKey: bundleHash,
		}).
		WithLabels(bundle.Spec.Target.ConfigMap.GetLabels()).
		WithData(stringData).
		WithBinaryData(binaryData)

	if _, err = r.patchClusterBundleConfigMap(ctx, patch); err != nil {
		return false, fmt.Errorf("failed to patch %s %s: %w", target.Kind, target.NamespacedName, err)
	}

	logf.FromContext(ctx).V(2).Info("applied clusterbundle to namespace",
		"dataKeys", slices.Sorted(maps.Keys(stringData)),
		"binaryDataKeys", slices.Sorted(maps.Keys(binaryData)),
	)
	return true, nil
}

func (r *ClusterBundleReconciler) applyClusterBundleSecret(
	ctx context.Context,
	target Resource,
	bundle *trustmanagerapi.ClusterBundle,
	resolvedBundle source.BundleData,
) (bool, error) {
	if bundle.Spec.Target.Secret == nil {
		return false, fmt.Errorf("target not defined")
	}

	targetObj := &metav1.PartialObjectMetadata{
		TypeMeta: metav1.TypeMeta{Kind: string(target.Kind), APIVersion: "v1"},
	}
	err := r.Cache.Get(ctx, target.NamespacedName, targetObj)
	if err != nil && !apierrors.IsNotFound(err) {
		return false, fmt.Errorf("failed to get %s %s: %w", target.Kind, target.NamespacedName, err)
	}

	stringData, binaryData, err := clusterBundleTargetData(resolvedBundle.CertPool, bundle.Spec.Target.Secret.Data)
	if err != nil {
		return false, err
	}
	data := make(map[string][]byte, len(stringData)+len(binaryData))
	for k, v := range stringData {
		data[k] = []byte(v)
	}
	maps.Copy(data, binaryData)

	bundleHash := ClusterBundleTargetHash(resolvedBundle.CertPool.PEM(), bundle.Spec.Target.Secret)

	if !apierrors.IsNotFound(err) {
		needsUpdate, updateErr := r.clusterBundleNeedsUpdate(targetObj, bundle, bundleHash, bundle.Spec.Target.Secret)
		if updateErr != nil {
			return false, updateErr
		}
		if !needsUpdate {
			return false, nil
		}
	}

	patch := prepareClusterBundleTargetPatch(coreapplyconfig.Secret(target.Name, target.Namespace), bundle).
		WithAnnotations(bundle.Spec.Target.Secret.GetAnnotations()).
		WithAnnotations(map[string]string{
			trustmanagerapi.BundleHashAnnotationKey: bundleHash,
		}).
		WithLabels(bundle.Spec.Target.Secret.GetLabels()).
		WithData(data)

	if _, err = r.patchClusterBundleSecret(ctx, patch); err != nil {
		return false, fmt.Errorf("failed to patch %s %s: %w", target.Kind, target.NamespacedName, err)
	}

	logf.FromContext(ctx).V(2).Info("applied clusterbundle to namespace",
		"dataKeys", slices.Sorted(maps.Keys(data)),
	)
	return true, nil
}

func (r *ClusterBundleReconciler) clusterBundleNeedsUpdate(
	obj *metav1.PartialObjectMetadata,
	bundle *trustmanagerapi.ClusterBundle,
	bundleHash string,
	target *trustmanagerapi.KeyValueTarget,
) (bool, error) {
	needsUpdate := !metav1.IsControlledBy(obj, bundle) ||
		obj.GetLabels()[trustmanagerapi.BundleLabelKey] != bundle.Name ||
		obj.GetAnnotations()[trustmanagerapi.BundleHashAnnotationKey] != bundleHash

	expected := sets.New[string]()
	for _, entry := range target.Data {
		expected.Insert(entry.Key)
	}
	properties, err := listManagedProperties(obj, ssa_client.FieldManager, "data", "binaryData")
	if err != nil {
		return false, fmt.Errorf("failed to list managed properties: %w", err)
	}
	if !properties.Equal(expected) {
		needsUpdate = true
	}
	return needsUpdate, nil
}

func prepareClusterBundleTargetPatch[T targetApplyConfiguration[T]](target T, bundle *trustmanagerapi.ClusterBundle) T {
	return target.
		WithLabels(map[string]string{
			trustmanagerapi.BundleLabelKey: bundle.Name,
		}).
		WithOwnerReferences(
			metav1applyconfig.OwnerReference().
				WithAPIVersion(trustmanagerapi.SchemeGroupVersion.String()).
				WithKind(trustmanagerapi.ClusterBundleKind).
				WithName(bundle.GetName()).
				WithUID(bundle.GetUID()).
				WithBlockOwnerDeletion(true).
				WithController(true),
		)
}

func (r *ClusterBundleReconciler) patchClusterBundleConfigMap(ctx context.Context, applyConfig *coreapplyconfig.ConfigMapApplyConfiguration) (*corev1.ConfigMap, error) {
	if r.PatchResourceOverwrite != nil {
		return nil, r.PatchResourceOverwrite(ctx, applyConfig)
	}
	obj := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: *applyConfig.Name, Namespace: *applyConfig.Namespace},
	}
	encodedPatch, err := json.Marshal(applyConfig)
	if err != nil {
		return nil, err
	}
	return obj, r.Client.Patch(ctx, obj, ssa_client.ApplyPatch{Patch: encodedPatch}, ssa_client.FieldManager, client.ForceOwnership)
}

func (r *ClusterBundleReconciler) patchClusterBundleSecret(ctx context.Context, applyConfig *coreapplyconfig.SecretApplyConfiguration) (*corev1.Secret, error) {
	if r.PatchResourceOverwrite != nil {
		return nil, r.PatchResourceOverwrite(ctx, applyConfig)
	}
	obj := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: *applyConfig.Name, Namespace: *applyConfig.Namespace},
	}
	encodedPatch, err := json.Marshal(applyConfig)
	if err != nil {
		return nil, err
	}
	return obj, r.Client.Patch(ctx, obj, ssa_client.ApplyPatch{Patch: encodedPatch}, ssa_client.FieldManager, client.ForceOwnership)
}

func clusterBundleTargetData(pool *util.CertPool, entries []trustmanagerapi.TargetKeyValue) (map[string]string, map[string][]byte, error) {
	stringData := map[string]string{}
	binaryData := map[string][]byte{}
	pem := pool.PEM()

	for _, entry := range entries {
		format := entry.Format
		if format == "" {
			format = trustmanagerapi.BundleFormatPEM
		}
		switch format {
		case trustmanagerapi.BundleFormatPEM:
			stringData[entry.Key] = pem
		case trustmanagerapi.BundleFormatPKCS12:
			password := trustmanagerapi.DefaultPKCS12Password
			if entry.Password != nil {
				password = *entry.Password
			}
			profile := trustapi.PKCS12Profile(entry.Profile)
			if profile == "" {
				profile = trustapi.LegacyDESPKCS12Profile
			}
			encoded, err := truststore.NewPKCS12Encoder(password, profile).Encode(pool)
			if err != nil {
				return nil, nil, fmt.Errorf("failed to encode PKCS12 for key %q: %w", entry.Key, err)
			}
			binaryData[entry.Key] = encoded
		default:
			return nil, nil, fmt.Errorf("unsupported target format %q", format)
		}
	}
	return stringData, binaryData, nil
}

// ClusterBundleTargetHash hashes PEM content and target metadata for change detection.
func ClusterBundleTargetHash(pem string, target *trustmanagerapi.KeyValueTarget) string {
	hash := sha256.New()
	_, _ = hash.Write([]byte(pem))

	if target != nil {
		for _, entry := range target.Data {
			_, _ = hash.Write([]byte(entry.Key))
			_, _ = hash.Write([]byte(entry.Format))
			if entry.Password != nil {
				_, _ = hash.Write([]byte(*entry.Password))
			}
			_, _ = hash.Write([]byte(entry.Profile))
		}
		annotations := target.GetAnnotations()
		for _, k := range slices.Sorted(maps.Keys(annotations)) {
			_, _ = hash.Write([]byte(k + annotations[k]))
		}
		labels := target.GetLabels()
		for _, k := range slices.Sorted(maps.Keys(labels)) {
			_, _ = hash.Write([]byte(k + labels[k]))
		}
	}

	sum := hash.Sum(nil)
	return hex.EncodeToString(sum)
}
