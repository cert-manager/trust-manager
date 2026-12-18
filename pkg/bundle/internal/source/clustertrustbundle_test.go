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
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	certificatesv1 "k8s.io/api/certificates/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	trustmanagerapi "github.com/cert-manager/trust-manager/pkg/apis/trustmanager/v1alpha2"
	"github.com/cert-manager/trust-manager/test"
	"github.com/cert-manager/trust-manager/test/dummy"
)

func Test_BuildClusterBundle_ClusterTrustBundle(t *testing.T) {
	tests := map[string]struct {
		spec                       trustmanagerapi.BundleSpec
		objects                    []runtime.Object
		clusterTrustBundlesEnabled bool
		expData                    string
		expNotFound                bool
		expUnavailable             bool
		expError                   bool
	}{
		"named ClusterTrustBundle found": {
			spec: trustmanagerapi.BundleSpec{
				SourceRefs: []trustmanagerapi.BundleSourceRef{{
					SourceReference: trustmanagerapi.SourceReference{
						Kind: trustmanagerapi.ClusterTrustBundleKind,
						Name: "platform-cas",
					},
				}},
			},
			objects: []runtime.Object{
				&certificatesv1.ClusterTrustBundle{
					ObjectMeta: metav1.ObjectMeta{Name: "platform-cas"},
					Spec:       certificatesv1.ClusterTrustBundleSpec{TrustBundle: dummy.TestCertificate1},
				},
			},
			clusterTrustBundlesEnabled: true,
			expData:                    dummy.JoinCerts(dummy.TestCertificate1),
		},
		"named ClusterTrustBundle missing": {
			spec: trustmanagerapi.BundleSpec{
				SourceRefs: []trustmanagerapi.BundleSourceRef{{
					SourceReference: trustmanagerapi.SourceReference{
						Kind: trustmanagerapi.ClusterTrustBundleKind,
						Name: "missing",
					},
				}},
			},
			clusterTrustBundlesEnabled: true,
			expError:                   true,
			expNotFound:                true,
		},
		"selector matches multiple ClusterTrustBundles": {
			spec: trustmanagerapi.BundleSpec{
				SourceRefs: []trustmanagerapi.BundleSourceRef{{
					SourceReference: trustmanagerapi.SourceReference{
						Kind: trustmanagerapi.ClusterTrustBundleKind,
						Selector: &metav1.LabelSelector{
							MatchLabels: map[string]string{"trust": "true"},
						},
					},
				}},
			},
			objects: []runtime.Object{
				&certificatesv1.ClusterTrustBundle{
					ObjectMeta: metav1.ObjectMeta{Name: "a", Labels: map[string]string{"trust": "true"}},
					Spec:       certificatesv1.ClusterTrustBundleSpec{TrustBundle: dummy.TestCertificate1},
				},
				&certificatesv1.ClusterTrustBundle{
					ObjectMeta: metav1.ObjectMeta{Name: "b", Labels: map[string]string{"trust": "true"}},
					Spec:       certificatesv1.ClusterTrustBundleSpec{TrustBundle: dummy.TestCertificate2},
				},
			},
			clusterTrustBundlesEnabled: true,
			expData:                    dummy.JoinCerts(dummy.TestCertificate2, dummy.TestCertificate1),
		},
		"selector matches zero ClusterTrustBundles": {
			spec: trustmanagerapi.BundleSpec{
				SourceRefs: []trustmanagerapi.BundleSourceRef{{
					SourceReference: trustmanagerapi.SourceReference{
						Kind: trustmanagerapi.ClusterTrustBundleKind,
						Selector: &metav1.LabelSelector{
							MatchLabels: map[string]string{"trust": "true"},
						},
					},
				}},
			},
			clusterTrustBundlesEnabled: true,
			expError:                   true,
			expNotFound:                true,
		},
		"empty trustBundle contributes nothing and fails when alone": {
			spec: trustmanagerapi.BundleSpec{
				SourceRefs: []trustmanagerapi.BundleSourceRef{{
					SourceReference: trustmanagerapi.SourceReference{
						Kind: trustmanagerapi.ClusterTrustBundleKind,
						Name: "empty",
					},
				}},
			},
			objects: []runtime.Object{
				&certificatesv1.ClusterTrustBundle{
					ObjectMeta: metav1.ObjectMeta{Name: "empty"},
					Spec:       certificatesv1.ClusterTrustBundleSpec{TrustBundle: ""},
				},
			},
			clusterTrustBundlesEnabled: true,
			expError:                   true,
			expNotFound:                true,
		},
		"API unavailable": {
			spec: trustmanagerapi.BundleSpec{
				SourceRefs: []trustmanagerapi.BundleSourceRef{{
					SourceReference: trustmanagerapi.SourceReference{
						Kind: trustmanagerapi.ClusterTrustBundleKind,
						Name: "platform-cas",
					},
				}},
			},
			clusterTrustBundlesEnabled: false,
			expError:                   true,
			expUnavailable:             true,
		},
		"inline plus ClusterTrustBundle": {
			spec: trustmanagerapi.BundleSpec{
				SourceRefs: []trustmanagerapi.BundleSourceRef{{
					SourceReference: trustmanagerapi.SourceReference{
						Kind: trustmanagerapi.ClusterTrustBundleKind,
						Name: "platform-cas",
					},
				}},
				InLineCAs: dummy.TestCertificate2,
			},
			objects: []runtime.Object{
				&certificatesv1.ClusterTrustBundle{
					ObjectMeta: metav1.ObjectMeta{Name: "platform-cas"},
					Spec:       certificatesv1.ClusterTrustBundleSpec{TrustBundle: dummy.TestCertificate1},
				},
			},
			clusterTrustBundlesEnabled: true,
			expData:                    dummy.JoinCerts(dummy.TestCertificate2, dummy.TestCertificate1),
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			scheme := test.Scheme
			require.NoError(t, certificatesv1.AddToScheme(scheme))

			builder := &ClusterBundleBuilder{
				Reader:                     fake.NewClientBuilder().WithScheme(scheme).WithRuntimeObjects(tt.objects...).Build(),
				ClusterTrustBundlesEnabled: tt.clusterTrustBundlesEnabled,
			}
			data, err := builder.BuildClusterBundle(t.Context(), tt.spec)
			if tt.expError {
				require.Error(t, err)
				assert.Equal(t, tt.expNotFound, errors.As(err, &NotFoundError{}))
				assert.Equal(t, tt.expUnavailable, errors.As(err, &UnavailableError{}))
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.expData, data.CertPool.PEM())
		})
	}
}
