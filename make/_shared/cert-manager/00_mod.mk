# Copyright 2023 The cert-manager Authors.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

images_amd64 ?=
images_arm64 ?=

# renovate: datasource=github-releases packageName=cert-manager/cert-manager
cert_manager_version := v1.22.0

images_amd64 += quay.io/jetstack/cert-manager-controller:$(cert_manager_version)@sha256:9ac8a9d96f95e85f4be4d739f518990a6a5366e59033a3c37b3f4b7f5ca9466e
images_amd64 += quay.io/jetstack/cert-manager-cainjector:$(cert_manager_version)@sha256:f83913216e26ac32405698b64d9df25882417429130de99078241301eb3048a2
images_amd64 += quay.io/jetstack/cert-manager-webhook:$(cert_manager_version)@sha256:a92e20fc9ea671848eb45bbd3e2194b5a26be92f2da4b68ff0dc2071f3f0d707
images_amd64 += quay.io/jetstack/cert-manager-startupapicheck:$(cert_manager_version)@sha256:f336355b9936264a192f1000b706287ecfe85e557b971087ed9a373b91eacac6

images_arm64 += quay.io/jetstack/cert-manager-controller:$(cert_manager_version)@sha256:ad9483776565d5b1a5abd43f6f529f1596937750f164818fcce01865fce26312
images_arm64 += quay.io/jetstack/cert-manager-cainjector:$(cert_manager_version)@sha256:3fa3f2b09cab0da770085c0df3ee6131597aaf852ac80429252132c358c775cb
images_arm64 += quay.io/jetstack/cert-manager-webhook:$(cert_manager_version)@sha256:544105ebf4cb93315f77b7b0f21906c0ee0ecb70871193a9077d6a9a434481c3
images_arm64 += quay.io/jetstack/cert-manager-startupapicheck:$(cert_manager_version)@sha256:58554c45fdb31c278f0e18625f8229b852f9fefd907cc5b558dd3a8ddda2b49f
