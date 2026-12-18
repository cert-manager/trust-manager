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

package bundle

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	certificatesv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/selection"
	"k8s.io/apimachinery/pkg/types"
	utilerrors "k8s.io/apimachinery/pkg/util/errors"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/tools/events"
	"k8s.io/utils/clock"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	ctrlsource "sigs.k8s.io/controller-runtime/pkg/source"

	trustapi "github.com/cert-manager/trust-manager/pkg/apis/trust/v1alpha1"
	trustmanagerapi "github.com/cert-manager/trust-manager/pkg/apis/trustmanager/v1alpha2"
	"github.com/cert-manager/trust-manager/pkg/bundle/controller"
	"github.com/cert-manager/trust-manager/pkg/bundle/internal/source"
	"github.com/cert-manager/trust-manager/pkg/bundle/internal/ssa_client"
	"github.com/cert-manager/trust-manager/pkg/bundle/internal/target"
	"github.com/cert-manager/trust-manager/pkg/fspkg"
)

// ClusterBundleReconciler reconciles user-authored ClusterBundle objects.
type ClusterBundleReconciler struct {
	client.Client
	recorder events.EventRecorder
	clock    clock.Clock
	controller.Options

	builder          *source.ClusterBundleBuilder
	targetReconciler *target.ClusterBundleReconciler
}

// APIAvailability captures discovery results used to gate controller setup.
type APIAvailability struct {
	ClusterBundle      bool
	ClusterTrustBundle bool
}

// DiscoverAPIAvailability checks whether ClusterBundle and ClusterTrustBundle APIs exist.
func DiscoverAPIAvailability(disco discovery.DiscoveryInterface) (APIAvailability, error) {
	var avail APIAvailability

	if ok, err := resourceExists(disco, trustmanagerapi.SchemeGroupVersion.String(), trustmanagerapi.ClusterBundleKind); err != nil {
		return avail, err
	} else {
		avail.ClusterBundle = ok
	}

	if ok, err := resourceExists(disco, certificatesv1.SchemeGroupVersion.String(), "ClusterTrustBundle"); err != nil {
		return avail, err
	} else {
		avail.ClusterTrustBundle = ok
	}

	return avail, nil
}

func resourceExists(disco discovery.DiscoveryInterface, groupVersion, kind string) (bool, error) {
	resources, err := disco.ServerResourcesForGroupVersion(groupVersion)
	if err != nil {
		if isMissingAPI(err) {
			return false, nil
		}
		return false, fmt.Errorf("discovering %s: %w", groupVersion, err)
	}
	for _, r := range resources.APIResources {
		if r.Kind == kind {
			return true, nil
		}
	}
	return false, nil
}

func isMissingAPI(err error) bool {
	return discovery.IsGroupDiscoveryFailedError(err) ||
		meta.IsNoMatchError(err) ||
		apierrors.IsNotFound(err)
}

// SetupClusterBundleController registers the ClusterBundle reconciler when the API is available.
func SetupClusterBundleController(
	ctx context.Context,
	mgr manager.Manager,
	opts controller.Options,
	avail APIAvailability,
) error {
	if !avail.ClusterBundle {
		logf.FromContext(ctx).Info("ClusterBundle API not available; skipping ClusterBundle controller")
		return nil
	}

	targetRequirement, err := labels.NewRequirement(trustmanagerapi.BundleLabelKey, selection.Exists, nil)
	if err != nil {
		return fmt.Errorf("failed to create clusterbundle target label requirement: %w", err)
	}

	targetCacheNamespaces := setupCacheNamespaces(opts.TargetNamespaces...)
	targetCache, err := cache.New(mgr.GetConfig(), cache.Options{
		HTTPClient:                  mgr.GetHTTPClient(),
		Scheme:                      mgr.GetScheme(),
		Mapper:                      mgr.GetRESTMapper(),
		ReaderFailOnMissingInformer: true,
		DefaultLabelSelector:        labels.NewSelector().Add(*targetRequirement),
		DefaultNamespaces:           targetCacheNamespaces,
	})
	if err != nil {
		return fmt.Errorf("failed to create clusterbundle target cache: %w", err)
	}
	if err := mgr.Add(targetCache); err != nil {
		return fmt.Errorf("failed to add clusterbundle target cache to manager: %w", err)
	}

	r := &ClusterBundleReconciler{
		Client:   mgr.GetClient(),
		recorder: mgr.GetEventRecorder("clusterbundles"),
		clock:    clock.RealClock{},
		Options:  opts,
		builder: &source.ClusterBundleBuilder{
			Reader:                     mgr.GetClient(),
			Namespace:                  opts.Namespace,
			FilterExpiredCerts:         opts.FilterExpiredCerts,
			FilterNonCACerts:           opts.FilterNonCACerts,
			ClusterTrustBundlesEnabled: avail.ClusterTrustBundle,
		},
		targetReconciler: &target.ClusterBundleReconciler{
			Client: mgr.GetClient(),
			Cache:  targetCache,
		},
	}

	if opts.DefaultPackageLocation != "" {
		pkg, err := fspkg.LoadPackageFromFile(opts.DefaultPackageLocation)
		if err != nil {
			return fmt.Errorf("must load default package successfully when default package location is set: %w", err)
		}
		r.builder.DefaultPackage = &pkg
	}

	controller := ctrl.NewControllerManagedBy(mgr).
		Named("clusterbundles").
		Watches(&trustmanagerapi.ClusterBundle{}, &handler.EnqueueRequestForObject{}).
		WatchesRawSource(
			ctrlsource.Kind(
				targetCache,
				&metav1.PartialObjectMetadata{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "ConfigMap"}},
				handler.TypedEnqueueRequestForOwner[*metav1.PartialObjectMetadata](
					mgr.GetScheme(),
					mgr.GetRESTMapper(),
					&trustmanagerapi.ClusterBundle{},
					handler.OnlyControllerOwner(),
				),
			),
		)

	if opts.SecretTargetsEnabled {
		controller.WatchesRawSource(
			ctrlsource.Kind(
				targetCache,
				&metav1.PartialObjectMetadata{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"}},
				handler.TypedEnqueueRequestForOwner[*metav1.PartialObjectMetadata](
					mgr.GetScheme(),
					mgr.GetRESTMapper(),
					&trustmanagerapi.ClusterBundle{},
					handler.OnlyControllerOwner(),
				),
			),
		)
	}

	controller.
		Watches(&corev1.Namespace{}, r.enqueueRequestsFromClusterBundleFunc(
			func(obj client.Object, bundle trustmanagerapi.ClusterBundle) bool {
				selector, err := metav1.LabelSelectorAsSelector(bundle.Spec.Target.NamespaceSelector)
				if err != nil {
					return false
				}
				return selector.Matches(labels.Set(obj.GetLabels()))
			})).
		Watches(&corev1.ConfigMap{}, r.enqueueRequestsFromClusterBundleFunc(
			func(obj client.Object, bundle trustmanagerapi.ClusterBundle) bool {
				for _, s := range bundle.Spec.SourceRefs {
					if s.Kind == trustmanagerapi.ConfigMapKind && sourceSelectsObjectV2(s, obj) {
						return true
					}
				}
				return false
			}), builder.WithPredicates(inNamespacePredicate(opts.Namespace))).
		Watches(&corev1.Secret{}, r.enqueueRequestsFromClusterBundleFunc(
			func(obj client.Object, bundle trustmanagerapi.ClusterBundle) bool {
				for _, s := range bundle.Spec.SourceRefs {
					if s.Kind == trustmanagerapi.SecretKind && sourceSelectsObjectV2(s, obj) {
						return true
					}
				}
				return false
			}), builder.WithPredicates(inNamespacePredicate(opts.Namespace)))

	if avail.ClusterTrustBundle {
		controller.Watches(&certificatesv1.ClusterTrustBundle{}, r.enqueueRequestsFromClusterBundleFunc(
			func(obj client.Object, bundle trustmanagerapi.ClusterBundle) bool {
				for _, s := range bundle.Spec.SourceRefs {
					if s.Kind == trustmanagerapi.ClusterTrustBundleKind && sourceSelectsObjectV2(s, obj) {
						return true
					}
				}
				return false
			}))
	}

	if err := controller.Complete(r); err != nil {
		return fmt.Errorf("failed to create ClusterBundle controller: %w", err)
	}
	return nil
}

func (r *ClusterBundleReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	statusPatch, resultErr := r.reconcileClusterBundle(ctx, req)
	if statusPatch != nil {
		con, patch, err := ssa_client.GenerateClusterBundleStatusPatch(req.Name, statusPatch)
		if err != nil {
			return ctrl.Result{}, utilerrors.NewAggregate([]error{resultErr, fmt.Errorf("failed to generate clusterbundle status patch: %w", err)})
		}
		if err := r.Status().Patch(ctx, con, patch, ssa_client.FieldManager, client.ForceOwnership); err != nil {
			return ctrl.Result{}, utilerrors.NewAggregate([]error{resultErr, fmt.Errorf("failed to apply clusterbundle status patch: %w", err)})
		}
	}
	return ctrl.Result{}, resultErr
}

func (r *ClusterBundleReconciler) reconcileClusterBundle(ctx context.Context, req ctrl.Request) (*trustmanagerapi.BundleStatus, error) {
	logger := logf.FromContext(ctx).WithValues("clusterbundle", req.Name)
	ctx = logf.IntoContext(ctx, logger)

	var bundle trustmanagerapi.ClusterBundle
	if err := r.Get(ctx, req.NamespacedName, &bundle); apierrors.IsNotFound(err) {
		return nil, nil
	} else if err != nil {
		return nil, fmt.Errorf("failed to get ClusterBundle %q: %w", req.Name, err)
	}

	if isOwnedByV1Alpha1Bundle(&bundle) {
		logger.V(2).Info("skipping ClusterBundle owned by v1alpha1 Bundle")
		return nil, nil
	}

	statusPatch := &trustmanagerapi.BundleStatus{
		DefaultCAPackageVersion: bundle.Status.DefaultCAPackageVersion,
	}

	resolvedBundle, err := r.builder.BuildClusterBundle(ctx, bundle.Spec)
	if err != nil {
		reason, message := "SourceBuildError", "failed to build bundle sources"
		switch {
		case errors.As(err, &source.NotFoundError{}):
			reason, message = "SourceNotFound", "bundle source was not found"
		case errors.As(err, &source.UnavailableError{}):
			reason, message = "SourceUnavailable", "bundle source API is not available"
		}
		errMsg := fmt.Sprintf("%s: %s", strings.ToUpper(message[:1])+message[1:], err)
		r.setCondition(&bundle.Status.Conditions, &statusPatch.Conditions, metav1.Condition{
			Type:               trustmanagerapi.BundleConditionSynced,
			Status:             metav1.ConditionFalse,
			Reason:             reason,
			Message:            errMsg,
			ObservedGeneration: bundle.Generation,
		})
		r.recorder.Eventf(&bundle, nil, corev1.EventTypeWarning, reason, "SyncFailed", errMsg)
		if reason == "SourceBuildError" {
			return statusPatch, fmt.Errorf("%s: %w", message, err)
		}
		return statusPatch, nil
	}

	if !r.SecretTargetsEnabled && bundle.Spec.Target.Secret != nil {
		r.setCondition(&bundle.Status.Conditions, &statusPatch.Conditions, metav1.Condition{
			Type:               trustmanagerapi.BundleConditionSynced,
			Status:             metav1.ConditionFalse,
			Reason:             "SecretTargetsDisabled",
			Message:            "ClusterBundle has Secret targets but the feature is disabled",
			ObservedGeneration: bundle.Generation,
		})
		return statusPatch, nil
	}

	namespaceSelector, err := metav1.LabelSelectorAsSelector(bundle.Spec.Target.NamespaceSelector)
	if err != nil {
		return nil, fmt.Errorf("failed to build NamespaceSelector: %w", err)
	}

	targetResources := map[target.Resource]struct{}{}
	var namespaceList corev1.NamespaceList
	if err := r.List(ctx, &namespaceList, &client.ListOptions{LabelSelector: namespaceSelector}); err != nil {
		return nil, fmt.Errorf("failed to list Namespaces: %w", err)
	}
	for _, namespace := range namespaceList.Items {
		if namespace.Status.Phase == corev1.NamespaceTerminating {
			continue
		}
		if len(r.TargetNamespaces) > 0 && !slices.Contains(r.TargetNamespaces, namespace.Name) {
			continue
		}
		nn := types.NamespacedName{Name: bundle.Name, Namespace: namespace.Name}
		if bundle.Spec.Target.Secret != nil {
			targetResources[target.Resource{Kind: target.KindSecret, NamespacedName: nn}] = struct{}{}
		}
		if bundle.Spec.Target.ConfigMap != nil {
			targetResources[target.Resource{Kind: target.KindConfigMap, NamespacedName: nn}] = struct{}{}
		}
	}

	targetKinds := []target.Kind{target.KindConfigMap}
	if r.SecretTargetsEnabled {
		targetKinds = append(targetKinds, target.KindSecret)
	}
	for _, kind := range targetKinds {
		targetList := &metav1.PartialObjectMetadataList{
			TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: string(kind)},
		}
		if err := r.targetReconciler.Cache.List(ctx, targetList, &client.ListOptions{
			LabelSelector: labels.SelectorFromSet(map[string]string{trustmanagerapi.BundleLabelKey: bundle.Name}),
		}); err != nil {
			return nil, fmt.Errorf("failed to list %ss: %w", kind, err)
		}
		for _, t := range targetList.Items {
			key := target.Resource{Kind: kind, NamespacedName: types.NamespacedName{Name: t.Name, Namespace: t.Namespace}}
			if _, ok := targetResources[key]; ok {
				continue
			}
			if t.GetDeletionTimestamp() != nil || !metav1.IsControlledBy(&t, &bundle) {
				continue
			}
			if _, err := r.targetReconciler.CleanupClusterBundleTarget(ctx, key, &bundle); err != nil {
				logger.Error(err, "failed to cleanup clusterbundle target")
			}
		}
	}

	for t := range targetResources {
		if _, err := r.targetReconciler.ApplyClusterBundleTarget(ctx, t, &bundle, resolvedBundle); err != nil {
			r.setCondition(&bundle.Status.Conditions, &statusPatch.Conditions, metav1.Condition{
				Type:               trustmanagerapi.BundleConditionSynced,
				Status:             metav1.ConditionFalse,
				Reason:             "TargetWriteFailed",
				Message:            fmt.Sprintf("Failed to sync ClusterBundle %s to namespace %q: %s", t.Kind, t.Namespace, err),
				ObservedGeneration: bundle.Generation,
			})
			return statusPatch, err
		}
	}

	statusPatch.DefaultCAPackageVersion = resolvedBundle.DefaultCAPackageStringID
	message := "Successfully synced ClusterBundle to namespaces that match this label selector: " + namespaceSelector.String()
	if namespaceSelector.Empty() {
		message = "Successfully synced ClusterBundle to all namespaces"
	}
	r.setCondition(&bundle.Status.Conditions, &statusPatch.Conditions, metav1.Condition{
		Type:               trustmanagerapi.BundleConditionSynced,
		Status:             metav1.ConditionTrue,
		Reason:             "Synced",
		Message:            message,
		ObservedGeneration: bundle.Generation,
	})
	r.recorder.Eventf(&bundle, nil, corev1.EventTypeNormal, "Synced", "Synced", message)
	return statusPatch, nil
}

func isOwnedByV1Alpha1Bundle(cb *trustmanagerapi.ClusterBundle) bool {
	bundleGV := trustapi.SchemeGroupVersion.String()
	for _, ref := range cb.OwnerReferences {
		if ref.Controller != nil && *ref.Controller &&
			ref.APIVersion == bundleGV &&
			ref.Kind == trustapi.BundleKind {
			return true
		}
	}
	return false
}

func (r *ClusterBundleReconciler) setCondition(existing *[]metav1.Condition, patch *[]metav1.Condition, condition metav1.Condition) {
	if condition.LastTransitionTime.IsZero() {
		condition.LastTransitionTime = metav1.NewTime(r.clock.Now())
	}
	if prev := meta.FindStatusCondition(*existing, condition.Type); prev != nil && prev.Status == condition.Status {
		condition.LastTransitionTime = prev.LastTransitionTime
	}
	meta.SetStatusCondition(patch, condition)
}

func (r *ClusterBundleReconciler) enqueueRequestsFromClusterBundleFunc(
	fn func(obj client.Object, bundle trustmanagerapi.ClusterBundle) bool,
) handler.EventHandler {
	return handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, obj client.Object) []reconcile.Request {
		var list trustmanagerapi.ClusterBundleList
		if err := r.List(ctx, &list); err != nil {
			return nil
		}
		var reqs []reconcile.Request
		for _, bundle := range list.Items {
			if fn(obj, bundle) {
				reqs = append(reqs, reconcile.Request{NamespacedName: types.NamespacedName{Name: bundle.Name}})
			}
		}
		return reqs
	})
}

func sourceSelectsObjectV2(ref trustmanagerapi.BundleSourceRef, obj client.Object) bool {
	if ref.Name != "" {
		return ref.Name == obj.GetName()
	}
	if ref.Selector == nil {
		return false
	}
	selector, err := metav1.LabelSelectorAsSelector(ref.Selector)
	if err != nil {
		return false
	}
	return selector.Matches(labels.Set(obj.GetLabels()))
}
