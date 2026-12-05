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

package test

import (
	"context"
	"fmt"

	certificatesv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/klog/v2/ktesting"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	trustapi "github.com/cert-manager/trust-manager/pkg/apis/trust/v1alpha1"
	trustmanagerapi "github.com/cert-manager/trust-manager/pkg/apis/trustmanager/v1alpha2"
	"github.com/cert-manager/trust-manager/pkg/util"
	"github.com/cert-manager/trust-manager/test/dummy"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("ClusterBundle Controller", func() {
	var (
		ctx             context.Context
		targetNamespace *corev1.Namespace
	)

	BeforeEach(func() {
		_, ctx = ktesting.NewTestContext(GinkgoT())

		targetNamespace = &corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{
				GenerateName: "cb-target-",
				Labels: map[string]string{
					"trust-manager-test": "clusterbundle",
				},
			},
		}
		Expect(cl.Create(ctx, targetNamespace)).To(Succeed())
	})

	AfterEach(func() {
		Expect(client.IgnoreNotFound(cl.Delete(ctx, targetNamespace))).To(Succeed())
	})

	It("should sync a ClusterTrustBundle source by name into a ConfigMap target", func() {
		ctb := &certificatesv1.ClusterTrustBundle{
			ObjectMeta: metav1.ObjectMeta{GenerateName: "ctb-source-"},
			Spec: certificatesv1.ClusterTrustBundleSpec{
				TrustBundle: dummy.TestCertificate1,
			},
		}
		Expect(cl.Create(ctx, ctb)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(cl.Delete(context.Background(), ctb))).To(Succeed())
		})

		bundle := newClusterBundle(targetNamespace.Name, trustmanagerapi.BundleSpec{
			SourceRefs: []trustmanagerapi.BundleSourceRef{{
				SourceReference: trustmanagerapi.SourceReference{
					Kind: trustmanagerapi.ClusterTrustBundleKind,
					Name: ctb.Name,
				},
			}},
		})
		Expect(cl.Create(ctx, bundle)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(cl.Delete(context.Background(), bundle))).To(Succeed())
		})

		expected := expectedPoolPEM(dummy.TestCertificate1)
		eventuallyClusterBundleSynced(ctx, bundle.Name)
		assertClusterBundleTarget(ctx, bundle.Name, targetNamespace.Name, expected)
	})

	It("should merge inline, ConfigMap, Secret, and ClusterTrustBundle sources", func() {
		configMap := &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				GenerateName: "cb-cm-source-",
				Namespace:    trustNamespace,
			},
			Data: map[string]string{"ca.crt": dummy.TestCertificate1},
		}
		Expect(cl.Create(ctx, configMap)).To(Succeed())

		secret := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				GenerateName: "cb-secret-source-",
				Namespace:    trustNamespace,
			},
			Data: map[string][]byte{"ca.crt": []byte(dummy.TestCertificate2)},
		}
		Expect(cl.Create(ctx, secret)).To(Succeed())

		ctb := &certificatesv1.ClusterTrustBundle{
			ObjectMeta: metav1.ObjectMeta{GenerateName: "ctb-merge-"},
			Spec: certificatesv1.ClusterTrustBundleSpec{
				TrustBundle: dummy.TestCertificate3,
			},
		}
		Expect(cl.Create(ctx, ctb)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(cl.Delete(context.Background(), ctb))).To(Succeed())
		})

		bundle := newClusterBundle(targetNamespace.Name, trustmanagerapi.BundleSpec{
			SourceRefs: []trustmanagerapi.BundleSourceRef{
				{
					SourceReference: trustmanagerapi.SourceReference{
						Kind: trustmanagerapi.ConfigMapKind,
						Name: configMap.Name,
					},
					Key: "ca.crt",
				},
				{
					SourceReference: trustmanagerapi.SourceReference{
						Kind: trustmanagerapi.SecretKind,
						Name: secret.Name,
					},
					Key: "ca.crt",
				},
				{
					SourceReference: trustmanagerapi.SourceReference{
						Kind: trustmanagerapi.ClusterTrustBundleKind,
						Name: ctb.Name,
					},
				},
			},
			InLineCAs: dummy.TestCertificate4,
		})
		Expect(cl.Create(ctx, bundle)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(cl.Delete(context.Background(), bundle))).To(Succeed())
		})

		expected := expectedPoolPEM(
			dummy.TestCertificate1,
			dummy.TestCertificate2,
			dummy.TestCertificate3,
			dummy.TestCertificate4,
		)
		eventuallyClusterBundleSynced(ctx, bundle.Name)
		assertClusterBundleTarget(ctx, bundle.Name, targetNamespace.Name, expected)
	})

	It("should merge ClusterTrustBundles selected by label", func() {
		label := map[string]string{"cb-selector": "true"}
		ctb1 := &certificatesv1.ClusterTrustBundle{
			ObjectMeta: metav1.ObjectMeta{
				GenerateName: "ctb-sel-a-",
				Labels:       label,
			},
			Spec: certificatesv1.ClusterTrustBundleSpec{TrustBundle: dummy.TestCertificate1},
		}
		ctb2 := &certificatesv1.ClusterTrustBundle{
			ObjectMeta: metav1.ObjectMeta{
				GenerateName: "ctb-sel-b-",
				Labels:       label,
			},
			Spec: certificatesv1.ClusterTrustBundleSpec{TrustBundle: dummy.TestCertificate2},
		}
		Expect(cl.Create(ctx, ctb1)).To(Succeed())
		Expect(cl.Create(ctx, ctb2)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(cl.Delete(context.Background(), ctb1))).To(Succeed())
			Expect(client.IgnoreNotFound(cl.Delete(context.Background(), ctb2))).To(Succeed())
		})

		bundle := newClusterBundle(targetNamespace.Name, trustmanagerapi.BundleSpec{
			SourceRefs: []trustmanagerapi.BundleSourceRef{{
				SourceReference: trustmanagerapi.SourceReference{
					Kind: trustmanagerapi.ClusterTrustBundleKind,
					Selector: &metav1.LabelSelector{
						MatchLabels: label,
					},
				},
			}},
		})
		Expect(cl.Create(ctx, bundle)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(cl.Delete(context.Background(), bundle))).To(Succeed())
		})

		expected := expectedPoolPEM(dummy.TestCertificate1, dummy.TestCertificate2)
		eventuallyClusterBundleSynced(ctx, bundle.Name)
		assertClusterBundleTarget(ctx, bundle.Name, targetNamespace.Name, expected)
	})

	It("should set SourceNotFound when a named ClusterTrustBundle is missing", func() {
		bundle := newClusterBundle(targetNamespace.Name, trustmanagerapi.BundleSpec{
			SourceRefs: []trustmanagerapi.BundleSourceRef{{
				SourceReference: trustmanagerapi.SourceReference{
					Kind: trustmanagerapi.ClusterTrustBundleKind,
					Name: "does-not-exist-ctb",
				},
			}},
		})
		Expect(cl.Create(ctx, bundle)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(cl.Delete(context.Background(), bundle))).To(Succeed())
		})

		Eventually(func(g Gomega) {
			current := &trustmanagerapi.ClusterBundle{}
			g.Expect(cl.Get(ctx, client.ObjectKeyFromObject(bundle), current)).To(Succeed())
			cond := meta.FindStatusCondition(current.Status.Conditions, trustmanagerapi.BundleConditionSynced)
			g.Expect(cond).NotTo(BeNil())
			g.Expect(cond.Status).To(Equal(metav1.ConditionFalse))
			g.Expect(cond.Reason).To(Equal("SourceNotFound"))
			g.Expect(cond.ObservedGeneration).To(Equal(current.Generation))
		}, eventuallyTimeout, eventuallyPollInterval).Should(Succeed())

		cm := &corev1.ConfigMap{}
		err := cl.Get(ctx, client.ObjectKey{Namespace: targetNamespace.Name, Name: bundle.Name}, cm)
		Expect(apierrors.IsNotFound(err)).To(BeTrue(), "missing source must not create a target ConfigMap")
	})

	It("should reject ClusterTrustBundles with an empty trustBundle at the API", func() {
		// Kubernetes validates that ClusterTrustBundle.spec.trustBundle contains at least
		// one trust anchor, so an empty source object cannot be created for reconciliation.
		ctb := &certificatesv1.ClusterTrustBundle{
			ObjectMeta: metav1.ObjectMeta{GenerateName: "ctb-empty-"},
			Spec:       certificatesv1.ClusterTrustBundleSpec{TrustBundle: ""},
		}
		err := cl.Create(ctx, ctb)
		Expect(err).To(HaveOccurred())
		Expect(err.Error()).To(ContainSubstring("at least one trust anchor"))
	})

	It("should skip reconciliation when owned by a v1alpha1 Bundle", func() {
		ownerBundle := &trustapi.Bundle{
			ObjectMeta: metav1.ObjectMeta{GenerateName: "owner-bundle-"},
			Spec: trustapi.BundleSpec{
				Sources: []trustapi.BundleSource{{InLine: dummy.TestCertificate4}},
				Target: trustapi.BundleTarget{
					ConfigMap: &trustapi.TargetTemplate{Key: "from-bundle.crt"},
					NamespaceSelector: &metav1.LabelSelector{
						MatchLabels: map[string]string{"trust-manager-test": "clusterbundle"},
					},
				},
			},
		}
		Expect(cl.Create(ctx, ownerBundle)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(cl.Delete(context.Background(), ownerBundle))).To(Succeed())
		})

		owned := newClusterBundle(targetNamespace.Name, trustmanagerapi.BundleSpec{
			SourceRefs: []trustmanagerapi.BundleSourceRef{{
				SourceReference: trustmanagerapi.SourceReference{
					Kind: trustmanagerapi.ClusterTrustBundleKind,
					Name: "ignored-because-owned",
				},
			}},
			InLineCAs: dummy.TestCertificate1,
		})
		owned.OwnerReferences = []metav1.OwnerReference{{
			APIVersion:         trustapi.SchemeGroupVersion.String(),
			Kind:               trustapi.BundleKind,
			Name:               ownerBundle.Name,
			UID:                ownerBundle.UID,
			Controller:         ptr.To(true),
			BlockOwnerDeletion: ptr.To(true),
		}}
		Expect(cl.Create(ctx, owned)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(cl.Delete(context.Background(), owned))).To(Succeed())
		})

		Consistently(func(g Gomega) {
			current := &trustmanagerapi.ClusterBundle{}
			g.Expect(cl.Get(ctx, client.ObjectKeyFromObject(owned), current)).To(Succeed())
			g.Expect(current.Status.Conditions).To(BeEmpty())

			cm := &corev1.ConfigMap{}
			err := cl.Get(ctx, client.ObjectKey{Namespace: targetNamespace.Name, Name: owned.Name}, cm)
			g.Expect(apierrors.IsNotFound(err)).To(BeTrue())
		}, "3s", eventuallyPollInterval).Should(Succeed())
	})

	It("should reconcile a ClusterBundle that is not owned by a v1alpha1 Bundle", func() {
		bundle := newClusterBundle(targetNamespace.Name, trustmanagerapi.BundleSpec{
			InLineCAs: dummy.TestCertificate1,
		})
		Expect(cl.Create(ctx, bundle)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(cl.Delete(context.Background(), bundle))).To(Succeed())
		})

		expected := expectedPoolPEM(dummy.TestCertificate1)
		eventuallyClusterBundleSynced(ctx, bundle.Name)
		assertClusterBundleTarget(ctx, bundle.Name, targetNamespace.Name, expected)
	})
})

func newClusterBundle(targetNamespace string, spec trustmanagerapi.BundleSpec) *trustmanagerapi.ClusterBundle {
	spec.Target = trustmanagerapi.BundleTarget{
		ConfigMap: &trustmanagerapi.KeyValueTarget{
			Data: []trustmanagerapi.TargetKeyValue{{Key: "ca-bundle.crt"}},
		},
		NamespaceSelector: &metav1.LabelSelector{
			MatchLabels: map[string]string{
				"kubernetes.io/metadata.name": targetNamespace,
			},
		},
	}
	return &trustmanagerapi.ClusterBundle{
		ObjectMeta: metav1.ObjectMeta{GenerateName: "clusterbundle-"},
		Spec:       spec,
	}
}

func expectedPoolPEM(certs ...string) string {
	pool := util.NewCertPool()
	for _, cert := range certs {
		Expect(pool.AddCertsFromPEM([]byte(cert))).To(Succeed())
	}
	return pool.PEM()
}

func eventuallyClusterBundleSynced(ctx context.Context, name string) {
	GinkgoHelper()
	Eventually(func(g Gomega) {
		bundle := &trustmanagerapi.ClusterBundle{}
		g.Expect(cl.Get(ctx, client.ObjectKey{Name: name}, bundle)).To(Succeed())
		cond := meta.FindStatusCondition(bundle.Status.Conditions, trustmanagerapi.BundleConditionSynced)
		g.Expect(cond).NotTo(BeNil())
		g.Expect(cond.Status).To(Equal(metav1.ConditionTrue), fmt.Sprintf("reason=%s message=%s", cond.Reason, cond.Message))
		g.Expect(cond.Reason).To(Equal("Synced"))
		g.Expect(cond.ObservedGeneration).To(Equal(bundle.Generation))
	}, eventuallyTimeout, eventuallyPollInterval).Should(Succeed())
}

func assertClusterBundleTarget(ctx context.Context, name, namespace, expectedPEM string) {
	GinkgoHelper()
	bundle := &trustmanagerapi.ClusterBundle{}
	Expect(cl.Get(ctx, client.ObjectKey{Name: name}, bundle)).To(Succeed())

	Eventually(func(g Gomega) {
		cm := &corev1.ConfigMap{}
		g.Expect(cl.Get(ctx, client.ObjectKey{Namespace: namespace, Name: name}, cm)).To(Succeed())
		g.Expect(cm.Data).To(HaveKey("ca-bundle.crt"))
		g.Expect(cm.Data["ca-bundle.crt"]).To(Equal(expectedPEM))
		g.Expect(cm.Labels).To(HaveKeyWithValue(trustmanagerapi.BundleLabelKey, name))
		g.Expect(cm.Annotations).To(HaveKey(trustmanagerapi.BundleHashAnnotationKey))
		g.Expect(cm.OwnerReferences).To(ConsistOf(metav1.OwnerReference{
			APIVersion:         trustmanagerapi.SchemeGroupVersion.String(),
			Kind:               trustmanagerapi.ClusterBundleKind,
			Name:               name,
			UID:                bundle.UID,
			Controller:         ptr.To(true),
			BlockOwnerDeletion: ptr.To(true),
		}))
	}, eventuallyTimeout, eventuallyPollInterval).Should(Succeed())
}
