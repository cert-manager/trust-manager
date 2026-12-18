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
	"testing"

	"github.com/stretchr/testify/assert"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"

	trustapi "github.com/cert-manager/trust-manager/pkg/apis/trust/v1alpha1"
	trustmanagerapi "github.com/cert-manager/trust-manager/pkg/apis/trustmanager/v1alpha2"
)

func Test_isOwnedByV1Alpha1Bundle(t *testing.T) {
	tests := map[string]struct {
		owners []metav1.OwnerReference
		want   bool
	}{
		"no owners": {},
		"owned by v1alpha1 Bundle controller": {
			owners: []metav1.OwnerReference{{
				APIVersion: trustapi.SchemeGroupVersion.String(),
				Kind:       trustapi.BundleKind,
				Name:       "migrated",
				Controller: ptr.To(true),
			}},
			want: true,
		},
		"non-controller Bundle owner": {
			owners: []metav1.OwnerReference{{
				APIVersion: trustapi.SchemeGroupVersion.String(),
				Kind:       trustapi.BundleKind,
				Name:       "migrated",
				Controller: ptr.To(false),
			}},
		},
		"other controller owner": {
			owners: []metav1.OwnerReference{{
				APIVersion: "apps/v1",
				Kind:       "Deployment",
				Name:       "other",
				Controller: ptr.To(true),
			}},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			cb := &trustmanagerapi.ClusterBundle{ObjectMeta: metav1.ObjectMeta{OwnerReferences: tt.owners}}
			assert.Equal(t, tt.want, isOwnedByV1Alpha1Bundle(cb))
		})
	}
}
