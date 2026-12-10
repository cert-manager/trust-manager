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

package source

import (
	"context"
	"fmt"

	certificatesv1 "k8s.io/api/certificates/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	trustmanagerapi "github.com/cert-manager/trust-manager/pkg/apis/trustmanager/v1alpha2"
	"github.com/cert-manager/trust-manager/pkg/util"
)

// UnavailableError is returned when a required source API is not available in the cluster.
type UnavailableError struct{ error }

type clusterTrustBundleSource struct {
	client.Reader
	ref                        trustmanagerapi.BundleSourceRef
	clusterTrustBundlesEnabled bool
}

func (b clusterTrustBundleSource) addToCertPool(ctx context.Context, pool *util.CertPool) error {
	if !b.clusterTrustBundlesEnabled {
		return UnavailableError{fmt.Errorf("ClusterTrustBundle API (certificates.k8s.io/v1) is not available in this cluster")}
	}

	var bundles []certificatesv1.ClusterTrustBundle

	if b.ref.Name != "" {
		ctb := certificatesv1.ClusterTrustBundle{}
		if err := b.Get(ctx, client.ObjectKey{Name: b.ref.Name}, &ctb); err != nil {
			err = fmt.Errorf("failed to get ClusterTrustBundle %s: %w", b.ref.Name, err)
			if apierrors.IsNotFound(err) {
				err = NotFoundError{err}
			}
			return err
		}
		bundles = []certificatesv1.ClusterTrustBundle{ctb}
	} else {
		list := certificatesv1.ClusterTrustBundleList{}
		selector, selectorErr := metav1.LabelSelectorAsSelector(b.ref.Selector)
		if selectorErr != nil {
			return fmt.Errorf("failed to parse label selector as Selector for ClusterTrustBundle: %w", selectorErr)
		}
		if err := b.List(ctx, &list, client.MatchingLabelsSelector{Selector: selector}); err != nil {
			return fmt.Errorf("failed to get ClusterTrustBundleList: %w", err)
		} else if len(list.Items) == 0 {
			logf.FromContext(ctx).Info(fmt.Sprintf("label selector %s for ClusterTrustBundle didn't match any resources", selector.String()))
			return nil
		}
		bundles = list.Items
	}

	for _, ctb := range bundles {
		if ctb.Spec.TrustBundle == "" {
			continue
		}
		if err := pool.AddCertsFromPEM([]byte(ctb.Spec.TrustBundle)); err != nil {
			return InvalidPEMError{fmt.Errorf("invalid PEM data in ClusterTrustBundle %s: %w", ctb.Name, err)}
		}
	}
	return nil
}
