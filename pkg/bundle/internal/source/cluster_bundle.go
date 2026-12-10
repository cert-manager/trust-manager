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
	"path/filepath"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	trustmanagerapi "github.com/cert-manager/trust-manager/pkg/apis/trustmanager/v1alpha2"
	"github.com/cert-manager/trust-manager/pkg/fspkg"
	"github.com/cert-manager/trust-manager/pkg/util"
)

// ClusterBundleBuilder builds certificate data for a ClusterBundle from its v1alpha2 sources.
type ClusterBundleBuilder struct {
	client.Reader

	Namespace                  string
	DefaultPackage             *fspkg.Package
	FilterExpiredCerts         bool
	FilterNonCACerts           bool
	ClusterTrustBundlesEnabled bool
}

// BuildClusterBundle retrieves and concatenates all source data for a ClusterBundle.
func (b *ClusterBundleBuilder) BuildClusterBundle(ctx context.Context, spec trustmanagerapi.BundleSpec) (BundleData, error) {
	var resolved BundleData
	resolved.CertPool = util.NewCertPool(
		util.WithFilteredExpiredCerts(b.FilterExpiredCerts),
		util.WithFilteredNonCaCerts(b.FilterNonCACerts),
		util.WithLogger(logf.FromContext(ctx).WithName("cert-pool")),
	)

	for _, sourceRef := range spec.SourceRefs {
		var certSource bundleSource
		switch sourceRef.Kind {
		case trustmanagerapi.ConfigMapKind:
			certSource = &v2ConfigMapSource{Reader: b.Reader, Namespace: b.Namespace, ref: sourceRef}
		case trustmanagerapi.SecretKind:
			certSource = &v2SecretSource{Reader: b.Reader, Namespace: b.Namespace, ref: sourceRef}
		case trustmanagerapi.ClusterTrustBundleKind:
			certSource = &clusterTrustBundleSource{
				Reader:                     b.Reader,
				ref:                        sourceRef,
				clusterTrustBundlesEnabled: b.ClusterTrustBundlesEnabled,
			}
		default:
			return BundleData{}, fmt.Errorf("unsupported source kind %q", sourceRef.Kind)
		}
		if err := certSource.addToCertPool(ctx, resolved.CertPool); err != nil {
			return BundleData{}, err
		}
	}

	if spec.InLineCAs != "" {
		if err := (inlineBundleSource{pemData: spec.InLineCAs}).addToCertPool(ctx, resolved.CertPool); err != nil {
			return BundleData{}, err
		}
	}

	if spec.DefaultCAs.Provider == trustmanagerapi.DefaultCAsProviderSystem {
		if b.DefaultPackage == nil {
			return BundleData{}, NotFoundError{fmt.Errorf("no default package was specified when trust-manager was started; default CAs not available")}
		}
		if err := (defaultCAsBundleSource{pemData: b.DefaultPackage.Bundle}).addToCertPool(ctx, resolved.CertPool); err != nil {
			return BundleData{}, err
		}
		resolved.DefaultCAPackageStringID = b.DefaultPackage.StringID()
	}

	// Empty selector matches are allowed to contribute zero certs. An empty final pool
	// is still treated as an error so we do not publish blank targets by accident when a
	// named source was expected to provide certificates.
	if resolved.CertPool.Size() == 0 {
		return BundleData{}, NotFoundError{fmt.Errorf("couldn't find any valid certificates in bundle")}
	}

	return resolved, nil
}

type v2ConfigMapSource struct {
	client.Reader
	Namespace string
	ref       trustmanagerapi.BundleSourceRef
}

func (b v2ConfigMapSource) addToCertPool(ctx context.Context, pool *util.CertPool) error {
	var configMaps []corev1.ConfigMap

	if b.ref.Name != "" {
		cm := corev1.ConfigMap{}
		if err := b.Get(ctx, client.ObjectKey{Namespace: b.Namespace, Name: b.ref.Name}, &cm); err != nil {
			err = fmt.Errorf("failed to get ConfigMap %s/%s: %w", b.Namespace, b.ref.Name, err)
			if apierrors.IsNotFound(err) {
				err = NotFoundError{err}
			}
			return err
		}
		configMaps = []corev1.ConfigMap{cm}
	} else {
		cml := corev1.ConfigMapList{}
		selector, selectorErr := metav1.LabelSelectorAsSelector(b.ref.Selector)
		if selectorErr != nil {
			return fmt.Errorf("failed to parse label selector as Selector for ConfigMap in namespace %s: %w", b.Namespace, selectorErr)
		}
		if err := b.List(ctx, &cml, client.MatchingLabelsSelector{Selector: selector}); err != nil {
			return fmt.Errorf("failed to get ConfigMapList: %w", err)
		} else if len(cml.Items) == 0 {
			logf.FromContext(ctx).Info(fmt.Sprintf("label selector %s for ConfigMap didn't match any resources", selector.String()))
			return nil
		}
		configMaps = cml.Items
	}

	for _, cm := range configMaps {
		if err := addMatchedConfigMapKeys(pool, cm, b.ref.Key); err != nil {
			return err
		}
	}
	return nil
}

func addMatchedConfigMapKeys(pool *util.CertPool, cm corev1.ConfigMap, keyPattern string) error {
	matched := false
	for key, data := range cm.Data {
		ok, err := keyMatches(keyPattern, key)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		matched = true
		if err := pool.AddCertsFromPEM([]byte(data)); err != nil {
			return InvalidPEMError{fmt.Errorf("invalid PEM data in ConfigMap %s/%s at key %q: %w", cm.Namespace, cm.Name, key, err)}
		}
	}
	for key, data := range cm.BinaryData {
		ok, err := keyMatches(keyPattern, key)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		matched = true
		if err := pool.AddCertsFromPEM(data); err != nil {
			return InvalidPEMError{fmt.Errorf("invalid PEM data in ConfigMap %s/%s at key %q: %w", cm.Namespace, cm.Name, key, err)}
		}
	}
	if !matched && !strings.Contains(keyPattern, "*") {
		return NotFoundError{fmt.Errorf("no data found in ConfigMap %s/%s at key %q", cm.Namespace, cm.Name, keyPattern)}
	}
	return nil
}

type v2SecretSource struct {
	client.Reader
	Namespace string
	ref       trustmanagerapi.BundleSourceRef
}

func (b v2SecretSource) addToCertPool(ctx context.Context, pool *util.CertPool) error {
	var secrets []corev1.Secret

	if b.ref.Name != "" {
		s := corev1.Secret{}
		if err := b.Get(ctx, client.ObjectKey{Namespace: b.Namespace, Name: b.ref.Name}, &s); err != nil {
			err = fmt.Errorf("failed to get Secret %s/%s: %w", b.Namespace, b.ref.Name, err)
			if apierrors.IsNotFound(err) {
				err = NotFoundError{err}
			}
			return err
		}
		secrets = []corev1.Secret{s}
	} else {
		sl := corev1.SecretList{}
		selector, selectorErr := metav1.LabelSelectorAsSelector(b.ref.Selector)
		if selectorErr != nil {
			return fmt.Errorf("failed to parse label selector as Selector for Secret in namespace %s: %w", b.Namespace, selectorErr)
		}
		if err := b.List(ctx, &sl, client.MatchingLabelsSelector{Selector: selector}); err != nil {
			return fmt.Errorf("failed to get SecretList: %w", err)
		} else if len(sl.Items) == 0 {
			logf.FromContext(ctx).Info(fmt.Sprintf("label selector %s for Secret didn't match any resources", selector.String()))
			return nil
		}
		secrets = sl.Items
	}

	for _, secret := range secrets {
		if b.ref.Key == "*" && secret.Type == corev1.SecretTypeTLS {
			return InvalidSecretError{fmt.Errorf("includeAllKeys is not supported for TLS Secrets such as %s/%s", secret.Namespace, secret.Name)}
		}
		matched := false
		for key, data := range secret.Data {
			ok, err := keyMatches(b.ref.Key, key)
			if err != nil {
				return err
			}
			if !ok {
				continue
			}
			matched = true
			if err := pool.AddCertsFromPEM(data); err != nil {
				return InvalidPEMError{fmt.Errorf("invalid PEM data in Secret %s/%s at key %q: %w", secret.Namespace, secret.Name, key, err)}
			}
		}
		if !matched && !strings.Contains(b.ref.Key, "*") {
			return NotFoundError{fmt.Errorf("no data found in Secret %s/%s at key %q", secret.Namespace, secret.Name, b.ref.Key)}
		}
	}
	return nil
}

func keyMatches(pattern, key string) (bool, error) {
	if pattern == "*" {
		return true, nil
	}
	if !strings.Contains(pattern, "*") {
		return pattern == key, nil
	}
	return filepath.Match(pattern, key)
}
