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

package ssa_client

import (
	"encoding/json"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	v1 "k8s.io/client-go/applyconfigurations/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	trustmanagerapi "github.com/cert-manager/trust-manager/pkg/apis/trustmanager/v1alpha2"
)

type clusterBundleStatusApplyConfiguration struct {
	v1.TypeMetaApplyConfiguration    `json:",inline"`
	*v1.ObjectMetaApplyConfiguration `json:"metadata,omitempty"`
	Status                           *trustmanagerapi.BundleStatus `json:"status,omitempty"`
}

func GenerateClusterBundleStatusPatch(
	name string,
	status *trustmanagerapi.BundleStatus,
) (*trustmanagerapi.ClusterBundle, client.Patch, error) {
	bundle := &trustmanagerapi.ClusterBundle{
		ObjectMeta: metav1.ObjectMeta{Name: name},
	}

	b := &clusterBundleStatusApplyConfiguration{
		ObjectMetaApplyConfiguration: &v1.ObjectMetaApplyConfiguration{},
	}
	b.WithName(name)
	b.WithKind(trustmanagerapi.ClusterBundleKind)
	b.WithAPIVersion(trustmanagerapi.SchemeGroupVersion.Identifier())
	b.Status = status

	encodedPatch, err := json.Marshal(b)
	if err != nil {
		return bundle, nil, err
	}

	return bundle, ApplyPatch{encodedPatch}, nil
}
