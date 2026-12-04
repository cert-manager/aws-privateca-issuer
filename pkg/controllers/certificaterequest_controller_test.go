/*
Copyright 2021.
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
package controllers

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	acmpcatypes "github.com/aws/aws-sdk-go-v2/service/acmpca/types"
	cmutil "github.com/cert-manager/cert-manager/pkg/api/util"
	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	cmmeta "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
	cmgen "github.com/cert-manager/cert-manager/test/unit/gen"
	"github.com/go-logr/logr"
	logrtesting "github.com/go-logr/logr/testing"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	v1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/client-go/tools/record"
	clocktesting "k8s.io/utils/clock/testing"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	issuerapi "github.com/cert-manager/aws-privateca-issuer/pkg/api/v1beta1"
	awspca "github.com/cert-manager/aws-privateca-issuer/pkg/aws"
)

type fakeProvisioner struct {
	cert            []byte
	caCert          []byte
	getErr          error
	signErr         error
	async           bool
	pcaTemplateName string
	issuedAts       []time.Time
}

func (p *fakeProvisioner) Sign(ctx context.Context, cr *cmapi.CertificateRequest, pcaTemplateName string, issuedAt time.Time, log logr.Logger) ([]byte, []byte, error) {
	p.pcaTemplateName = pcaTemplateName
	p.issuedAts = append(p.issuedAts, issuedAt)
	if p.signErr != nil {
		return nil, nil, p.signErr
	}
	metav1.SetMetaDataAnnotation(&cr.ObjectMeta, certificateArnAnnotation, "arn")
	if p.async {
		return nil, nil, nil
	}
	return p.cert, p.caCert, nil
}

func (p *fakeProvisioner) Get(ctx context.Context, cr *cmapi.CertificateRequest, certArn string, log logr.Logger) ([]byte, []byte, error) {
	return p.cert, p.caCert, p.getErr
}

func generateMockGetProvisioner(p *fakeProvisioner, err error) func(context.Context, client.Client, issuerapi.GenericIssuer, awspca.CredentialOptions) (awspca.GenericProvisioner, error) {
	return func(_ context.Context, _ client.Client, _ issuerapi.GenericIssuer, _ awspca.CredentialOptions) (awspca.GenericProvisioner, error) {
		return p, err
	}
}

func TestCertificateRequestReconcile(t *testing.T) {
	type testCase struct {
		name                         types.NamespacedName
		objects                      []client.Object
		expectedSignResult           ctrl.Result
		expectedGetResult            ctrl.Result
		expectedError                bool
		expectedReadyConditionStatus cmmeta.ConditionStatus
		expectedReadyConditionReason string
		expectedCertificate          []byte
		expectedCACertificate        []byte
		expectedTemplate             string
		expectNoCertArn              bool
		mockProvisioner              func(context.Context, client.Client, issuerapi.GenericIssuer, awspca.CredentialOptions) (awspca.GenericProvisioner, error)
	}
	tests := map[string]testCase{
		"success-issuer": {
			name: types.NamespacedName{Namespace: "ns1", Name: "cr1"},
			objects: []client.Object{
				cmgen.CertificateRequest(
					"cr1",
					cmgen.SetCertificateRequestNamespace("ns1"),
					cmgen.SetCertificateRequestIssuer(cmmeta.IssuerReference{
						Name:  "issuer1",
						Group: issuerapi.GroupVersion.Group,
						Kind:  "AWSPCAIssuer",
					}),
					cmgen.SetCertificateRequestStatusCondition(cmapi.CertificateRequestCondition{
						Type:   cmapi.CertificateRequestConditionReady,
						Status: cmmeta.ConditionUnknown,
					}),
				),
				&issuerapi.AWSPCAIssuer{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "issuer1",
						Namespace: "ns1",
					},
					Spec: issuerapi.AWSPCAIssuerSpec{
						SecretRef: issuerapi.AWSCredentialsSecretReference{
							SecretReference: v1.SecretReference{
								Name:      "issuer1-credentials",
								Namespace: "ns1",
							},
						},
						Region: "us-east-1",
						Arn:    "arn:aws:acm-pca:us-east-1:account:certificate-authority/12345678-1234-1234-1234-123456789012",
					},
					Status: issuerapi.AWSPCAIssuerStatus{
						Conditions: []metav1.Condition{
							{
								Type:   issuerapi.ConditionTypeReady,
								Status: metav1.ConditionTrue,
							},
						},
					},
				},
				&v1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "issuer1-credentials",
						Namespace: "ns1",
					},
					Data: map[string][]byte{
						"AWS_ACCESS_KEY_ID":     []byte("ZXhhbXBsZQ=="),
						"AWS_SECRET_ACCESS_KEY": []byte("ZXhhbXBsZQ=="),
					},
				},
			},
			expectedSignResult:           ctrl.Result{},
			expectedGetResult:            ctrl.Result{},
			expectedReadyConditionStatus: cmmeta.ConditionTrue,
			expectedReadyConditionReason: cmapi.CertificateRequestReasonIssued,
			expectedError:                false,
			expectedCertificate:          []byte("cert"),
			expectedCACertificate:        []byte("cacert"),
			mockProvisioner:              generateMockGetProvisioner(&fakeProvisioner{caCert: []byte("cacert"), cert: []byte("cert")}, nil),
		},
		"success-issuer-async-fallback": {
			name: types.NamespacedName{Namespace: "ns1", Name: "cr1"},
			objects: []client.Object{
				cmgen.CertificateRequest(
					"cr1",
					cmgen.SetCertificateRequestNamespace("ns1"),
					cmgen.SetCertificateRequestIssuer(cmmeta.IssuerReference{
						Name:  "issuer1",
						Group: issuerapi.GroupVersion.Group,
						Kind:  "AWSPCAIssuer",
					}),
					cmgen.SetCertificateRequestStatusCondition(cmapi.CertificateRequestCondition{
						Type:   cmapi.CertificateRequestConditionReady,
						Status: cmmeta.ConditionUnknown,
					}),
				),
				&issuerapi.AWSPCAIssuer{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "issuer1",
						Namespace: "ns1",
					},
					Spec: issuerapi.AWSPCAIssuerSpec{
						SecretRef: issuerapi.AWSCredentialsSecretReference{
							SecretReference: v1.SecretReference{
								Name:      "issuer1-credentials",
								Namespace: "ns1",
							},
						},
						Region: "us-east-1",
						Arn:    "arn:aws:acm-pca:us-east-1:account:certificate-authority/12345678-1234-1234-1234-123456789012",
					},
					Status: issuerapi.AWSPCAIssuerStatus{
						Conditions: []metav1.Condition{
							{
								Type:   issuerapi.ConditionTypeReady,
								Status: metav1.ConditionTrue,
							},
						},
					},
				},
				&v1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "issuer1-credentials",
						Namespace: "ns1",
					},
					Data: map[string][]byte{
						"AWS_ACCESS_KEY_ID":     []byte("ZXhhbXBsZQ=="),
						"AWS_SECRET_ACCESS_KEY": []byte("ZXhhbXBsZQ=="),
					},
				},
			},
			expectedSignResult:           ctrl.Result{Requeue: true},
			expectedGetResult:            ctrl.Result{},
			expectedReadyConditionStatus: cmmeta.ConditionTrue,
			expectedReadyConditionReason: cmapi.CertificateRequestReasonIssued,
			expectedError:                false,
			expectedCertificate:          []byte("cert"),
			expectedCACertificate:        []byte("cacert"),
			mockProvisioner:              generateMockGetProvisioner(&fakeProvisioner{caCert: []byte("cacert"), cert: []byte("cert"), async: true}, nil),
		},
		"success-cluster-issuer": {
			name: types.NamespacedName{Namespace: "ns1", Name: "cr1"},
			objects: []client.Object{
				cmgen.CertificateRequest(
					"cr1",
					cmgen.SetCertificateRequestNamespace("ns1"),
					cmgen.SetCertificateRequestIssuer(cmmeta.IssuerReference{
						Name:  "clusterissuer1",
						Group: issuerapi.GroupVersion.Group,
						Kind:  "AWSPCAClusterIssuer",
					}),
					cmgen.SetCertificateRequestStatusCondition(cmapi.CertificateRequestCondition{
						Type:   cmapi.CertificateRequestConditionReady,
						Status: cmmeta.ConditionUnknown,
					}),
				),
				&issuerapi.AWSPCAClusterIssuer{
					ObjectMeta: metav1.ObjectMeta{
						Name: "clusterissuer1",
					},
					Spec: issuerapi.AWSPCAIssuerSpec{
						SecretRef: issuerapi.AWSCredentialsSecretReference{
							SecretReference: v1.SecretReference{
								Name: "clusterissuer1-credentials",
							},
						},
						Region: "us-east-1",
						Arn:    "arn:aws:acm-pca:us-east-1:account:certificate-authority/12345678-1234-1234-1234-123456789012",
					},
					Status: issuerapi.AWSPCAIssuerStatus{
						Conditions: []metav1.Condition{
							{
								Type:   issuerapi.ConditionTypeReady,
								Status: metav1.ConditionTrue,
							},
						},
					},
				},
				&v1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Name: "clusterissuer1-credentials",
					},
					Data: map[string][]byte{
						"AWS_ACCESS_KEY_ID":     []byte("ZXhhbXBsZQ=="),
						"AWS_SECRET_ACCESS_KEY": []byte("ZXhhbXBsZQ=="),
					},
				},
			},
			expectedSignResult:           ctrl.Result{},
			expectedGetResult:            ctrl.Result{},
			expectedReadyConditionStatus: cmmeta.ConditionTrue,
			expectedReadyConditionReason: cmapi.CertificateRequestReasonIssued,
			expectedError:                false,
			expectedCertificate:          []byte("cert"),
			expectedCACertificate:        []byte("cacert"),
			mockProvisioner:              generateMockGetProvisioner(&fakeProvisioner{caCert: []byte("cacert"), cert: []byte("cert")}, nil),
		},
		"success-cluster-issuer-templated": {
			name: types.NamespacedName{Namespace: "ns1", Name: "cr1"},
			objects: []client.Object{
				cmgen.CertificateRequest(
					"cr1",
					cmgen.SetCertificateRequestNamespace("ns1"),
					cmgen.SetCertificateRequestIssuer(cmmeta.IssuerReference{
						Name:  "clusterissuer1",
						Group: issuerapi.GroupVersion.Group,
						Kind:  "AWSPCAClusterIssuer",
					}),
					cmgen.SetCertificateRequestStatusCondition(cmapi.CertificateRequestCondition{
						Type:   cmapi.CertificateRequestConditionReady,
						Status: cmmeta.ConditionUnknown,
					}),
				),
				&issuerapi.AWSPCAClusterIssuer{
					ObjectMeta: metav1.ObjectMeta{
						Name: "clusterissuer1",
					},
					Spec: issuerapi.AWSPCAIssuerSpec{
						SecretRef: issuerapi.AWSCredentialsSecretReference{
							SecretReference: v1.SecretReference{
								Name: "clusterissuer1-credentials",
							},
						},
						Region: "us-east-1",
						Arn:    "arn:aws:acm-pca:us-east-1:account:certificate-authority/12345678-1234-1234-1234-123456789012",
						PCATemplate: &issuerapi.PCATemplate{
							DefaultTemplateName: "EndEntityClientAuthCertificate/V1",
						},
					},
					Status: issuerapi.AWSPCAIssuerStatus{
						Conditions: []metav1.Condition{
							{
								Type:   issuerapi.ConditionTypeReady,
								Status: metav1.ConditionTrue,
							},
						},
					},
				},
				&v1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "clusterissuer1-credentials",
						Namespace: "ns1",
					},
					Data: map[string][]byte{
						"AWS_ACCESS_KEY_ID":     []byte("ZXhhbXBsZQ=="),
						"AWS_SECRET_ACCESS_KEY": []byte("ZXhhbXBsZQ=="),
					},
				},
			},
			expectedSignResult:           ctrl.Result{},
			expectedGetResult:            ctrl.Result{},
			expectedReadyConditionStatus: cmmeta.ConditionTrue,
			expectedReadyConditionReason: cmapi.CertificateRequestReasonIssued,
			expectedError:                false,
			expectedCertificate:          []byte("cert"),
			expectedCACertificate:        []byte("cacert"),
			expectedTemplate:             "EndEntityClientAuthCertificate/V1",
			mockProvisioner:              generateMockGetProvisioner(&fakeProvisioner{caCert: []byte("cacert"), cert: []byte("cert")}, nil),
		},
		"success-certificate-already-issued": {
			name: types.NamespacedName{Namespace: "ns1", Name: "cr1"},
			objects: []client.Object{
				cmgen.CertificateRequest(
					"cr1",
					cmgen.SetCertificateRequestNamespace("ns1"),
					cmgen.SetCertificateRequestIssuer(cmmeta.IssuerReference{
						Name:  "clusterissuer1",
						Group: issuerapi.GroupVersion.Group,
						Kind:  "AWSPCAClusterIssuer",
					}),
					cmgen.SetCertificateRequestStatusCondition(cmapi.CertificateRequestCondition{
						Type:   cmapi.CertificateRequestConditionReady,
						Reason: cmapi.CertificateRequestReasonIssued,
						Status: cmmeta.ConditionTrue,
					}),
					cmgen.SetCertificateRequestCertificate([]byte("oldCert")),
					cmgen.SetCertificateRequestCA([]byte("oldCaCert")),
				),
				&issuerapi.AWSPCAClusterIssuer{
					ObjectMeta: metav1.ObjectMeta{
						Name: "clusterissuer1",
					},
					Spec: issuerapi.AWSPCAIssuerSpec{
						SecretRef: issuerapi.AWSCredentialsSecretReference{
							SecretReference: v1.SecretReference{
								Name: "clusterissuer1-credentials",
							},
						},
						Region: "us-east-1",
						Arn:    "arn:aws:acm-pca:us-east-1:account:certificate-authority/12345678-1234-1234-1234-123456789012",
					},
					Status: issuerapi.AWSPCAIssuerStatus{
						Conditions: []metav1.Condition{
							{
								Type:   issuerapi.ConditionTypeReady,
								Status: metav1.ConditionTrue,
							},
						},
					},
				},
				&v1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Name: "clusterissuer1-credentials",
					},
					Data: map[string][]byte{
						"AWS_ACCESS_KEY_ID":     []byte("ZXhhbXBsZQ=="),
						"AWS_SECRET_ACCESS_KEY": []byte("ZXhhbXBsZQ=="),
					},
				},
			},
			expectedReadyConditionStatus: cmmeta.ConditionTrue,
			expectedReadyConditionReason: cmapi.CertificateRequestReasonIssued,
			expectedError:                false,
			expectedCertificate:          []byte("oldCert"),
			expectedCACertificate:        []byte("oldCaCert"),
			mockProvisioner:              generateMockGetProvisioner(&fakeProvisioner{caCert: []byte("oldCaCert"), cert: []byte("oldCert")}, nil),
		},
		"failure-aws-config-failure": {
			name: types.NamespacedName{Namespace: "ns1", Name: "cr1"},
			objects: []client.Object{
				cmgen.CertificateRequest(
					"cr1",
					cmgen.SetCertificateRequestNamespace("ns1"),
					cmgen.SetCertificateRequestIssuer(cmmeta.IssuerReference{
						Name:  "issuer1",
						Group: issuerapi.GroupVersion.Group,
						Kind:  "AWSPCAIssuer",
					}),
					cmgen.SetCertificateRequestStatusCondition(cmapi.CertificateRequestCondition{
						Type:   cmapi.CertificateRequestConditionReady,
						Status: cmmeta.ConditionUnknown,
					}),
				),
				&issuerapi.AWSPCAIssuer{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "issuer1",
						Namespace: "ns1",
					},
					Spec: issuerapi.AWSPCAIssuerSpec{
						SecretRef: issuerapi.AWSCredentialsSecretReference{
							SecretReference: v1.SecretReference{
								Name:      "issuer1-credentials",
								Namespace: "ns1",
							},
						},
						Region: "us-east-1",
						Arn:    "arn:aws:acm-pca:us-east-1:account:certificate-authority/12345678-1234-1234-1234-123456789012",
					},
					Status: issuerapi.AWSPCAIssuerStatus{
						Conditions: []metav1.Condition{
							{
								Type:   issuerapi.ConditionTypeReady,
								Status: metav1.ConditionTrue,
							},
						},
					},
				},
			},
			expectedReadyConditionStatus: cmmeta.ConditionFalse,
			expectedReadyConditionReason: cmapi.CertificateRequestReasonFailed,
			expectedError:                true,
			mockProvisioner:              generateMockGetProvisioner(nil, fmt.Errorf("Error getting provisioner")),
		},
		"failure-certificate-not-issued": {
			name: types.NamespacedName{Namespace: "ns1", Name: "cr1"},
			objects: []client.Object{
				cmgen.CertificateRequest(
					"cr1",
					cmgen.SetCertificateRequestNamespace("ns1"),
					cmgen.SetCertificateRequestIssuer(cmmeta.IssuerReference{
						Name:  "issuer1",
						Group: issuerapi.GroupVersion.Group,
						Kind:  "AWSPCAIssuer",
					}),
					cmgen.SetCertificateRequestStatusCondition(cmapi.CertificateRequestCondition{
						Type:   cmapi.CertificateRequestConditionReady,
						Status: cmmeta.ConditionUnknown,
					}),
				),
				&issuerapi.AWSPCAIssuer{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "issuer1",
						Namespace: "ns1",
					},
					Spec: issuerapi.AWSPCAIssuerSpec{
						SecretRef: issuerapi.AWSCredentialsSecretReference{
							SecretReference: v1.SecretReference{
								Name:      "issuer1-credentials",
								Namespace: "ns1",
							},
						},
						Region: "us-east-1",
						Arn:    "arn:aws:acm-pca:us-east-1:account:certificate-authority/12345678-1234-1234-1234-123456789012",
					},
					Status: issuerapi.AWSPCAIssuerStatus{
						Conditions: []metav1.Condition{
							{
								Type:   issuerapi.ConditionTypeReady,
								Status: metav1.ConditionTrue,
							},
						},
					},
				},
				&v1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "issuer1-credentials",
						Namespace: "ns1",
					},
					Data: map[string][]byte{
						"AWS_ACCESS_KEY_ID":     []byte("ZXhhbXBsZQ=="),
						"AWS_SECRET_ACCESS_KEY": []byte("ZXhhbXBsZQ=="),
					},
				},
			},
			expectedSignResult:           ctrl.Result{Requeue: true},
			expectedGetResult:            ctrl.Result{Requeue: true},
			expectedReadyConditionStatus: cmmeta.ConditionFalse,
			expectedReadyConditionReason: cmapi.CertificateRequestReasonPending,
			expectedError:                false,
			mockProvisioner:              generateMockGetProvisioner(&fakeProvisioner{getErr: &acmpcatypes.RequestInProgressException{}}, nil),
		},
		"failure-get-failure": {
			name: types.NamespacedName{Namespace: "ns1", Name: "cr1"},
			objects: []client.Object{
				cmgen.CertificateRequest(
					"cr1",
					cmgen.SetCertificateRequestNamespace("ns1"),
					cmgen.SetCertificateRequestIssuer(cmmeta.IssuerReference{
						Name:  "issuer1",
						Group: issuerapi.GroupVersion.Group,
						Kind:  "AWSPCAIssuer",
					}),
					cmgen.SetCertificateRequestStatusCondition(cmapi.CertificateRequestCondition{
						Type:   cmapi.CertificateRequestConditionReady,
						Status: cmmeta.ConditionUnknown,
					}),
				),
				&issuerapi.AWSPCAIssuer{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "issuer1",
						Namespace: "ns1",
					},
					Spec: issuerapi.AWSPCAIssuerSpec{
						SecretRef: issuerapi.AWSCredentialsSecretReference{
							SecretReference: v1.SecretReference{
								Name:      "issuer1-credentials",
								Namespace: "ns1",
							},
						},
						Region: "us-east-1",
						Arn:    "arn:aws:acm-pca:us-east-1:account:certificate-authority/12345678-1234-1234-1234-123456789012",
					},
					Status: issuerapi.AWSPCAIssuerStatus{
						Conditions: []metav1.Condition{
							{
								Type:   issuerapi.ConditionTypeReady,
								Status: metav1.ConditionTrue,
							},
						},
					},
				},
				&v1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "issuer1-credentials",
						Namespace: "ns1",
					},
					Data: map[string][]byte{
						"AWS_ACCESS_KEY_ID":     []byte("ZXhhbXBsZQ=="),
						"AWS_SECRET_ACCESS_KEY": []byte("ZXhhbXBsZQ=="),
					},
				},
			},
			expectedSignResult:           ctrl.Result{Requeue: true},
			expectedReadyConditionStatus: cmmeta.ConditionFalse,
			expectedReadyConditionReason: cmapi.CertificateRequestReasonFailed,
			expectedError:                false,
			mockProvisioner:              generateMockGetProvisioner(&fakeProvisioner{getErr: errors.New("Get failure")}, nil),
		},
		"pending-issuer-not-ready": {
			name: types.NamespacedName{Namespace: "ns1", Name: "cr1"},
			objects: []client.Object{
				cmgen.CertificateRequest(
					"cr1",
					cmgen.SetCertificateRequestNamespace("ns1"),
					cmgen.SetCertificateRequestIssuer(cmmeta.IssuerReference{
						Name:  "issuer1",
						Group: issuerapi.GroupVersion.Group,
						Kind:  "AWSPCAIssuer",
					}),
					cmgen.SetCertificateRequestStatusCondition(cmapi.CertificateRequestCondition{
						Type:   cmapi.CertificateRequestConditionReady,
						Status: cmmeta.ConditionUnknown,
					}),
				),
				&issuerapi.AWSPCAIssuer{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "issuer1",
						Namespace: "ns1",
					},
					Spec: issuerapi.AWSPCAIssuerSpec{
						SecretRef: issuerapi.AWSCredentialsSecretReference{
							SecretReference: v1.SecretReference{
								Name:      "issuer1-credentials",
								Namespace: "ns1",
							},
						},
						Region: "us-east-1",
						Arn:    "arn:aws:acm-pca:us-east-1:account:certificate-authority/12345678-1234-1234-1234-123456789012",
					},
					Status: issuerapi.AWSPCAIssuerStatus{
						Conditions: []metav1.Condition{
							{
								Type:   issuerapi.ConditionTypeReady,
								Status: metav1.ConditionFalse,
							},
						},
					},
				},
				&v1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "issuer1-credentials",
						Namespace: "ns1",
					},
					Data: map[string][]byte{
						"AWS_ACCESS_KEY_ID":     []byte("ZXhhbXBsZQ=="),
						"AWS_SECRET_ACCESS_KEY": []byte("ZXhhbXBsZQ=="),
					},
				},
			},
			expectedReadyConditionStatus: cmmeta.ConditionFalse,
			expectedReadyConditionReason: cmapi.CertificateRequestReasonPending,
			expectedError:                true,
		},
		"pending-issuer-not-found": {
			name: types.NamespacedName{Namespace: "ns1", Name: "cr1"},
			objects: []client.Object{
				cmgen.CertificateRequest(
					"cr1",
					cmgen.SetCertificateRequestNamespace("ns1"),
					cmgen.SetCertificateRequestIssuer(cmmeta.IssuerReference{
						Name:  "issuer1",
						Group: issuerapi.GroupVersion.Group,
						Kind:  "AWSPCAIssuer",
					}),
					cmgen.SetCertificateRequestStatusCondition(cmapi.CertificateRequestCondition{
						Type:   cmapi.CertificateRequestConditionReady,
						Status: cmmeta.ConditionUnknown,
					}),
				),
				&v1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "issuer1-credentials",
						Namespace: "ns1",
					},
					Data: map[string][]byte{
						"AWS_ACCESS_KEY_ID":     []byte("ZXhhbXBsZQ=="),
						"AWS_SECRET_ACCESS_KEY": []byte("ZXhhbXBsZQ=="),
					},
				},
			},
			expectedReadyConditionStatus: cmmeta.ConditionFalse,
			expectedReadyConditionReason: cmapi.CertificateRequestReasonPending,
			expectedError:                true,
		},
		"failure-sign-failure": {
			name: types.NamespacedName{Namespace: "ns1", Name: "cr1"},
			objects: []client.Object{
				cmgen.CertificateRequest(
					"cr1",
					cmgen.SetCertificateRequestNamespace("ns1"),
					cmgen.SetCertificateRequestIssuer(cmmeta.IssuerReference{
						Name:  "issuer1",
						Group: issuerapi.GroupVersion.Group,
						Kind:  "AWSPCAIssuer",
					}),
					cmgen.SetCertificateRequestStatusCondition(cmapi.CertificateRequestCondition{
						Type:   cmapi.CertificateRequestConditionReady,
						Status: cmmeta.ConditionUnknown,
					}),
				),
				&issuerapi.AWSPCAIssuer{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "issuer1",
						Namespace: "ns1",
					},
					Spec: issuerapi.AWSPCAIssuerSpec{
						SecretRef: issuerapi.AWSCredentialsSecretReference{
							SecretReference: v1.SecretReference{
								Name:      "issuer1-credentials",
								Namespace: "ns1",
							},
						},
						Region: "us-east-1",
						Arn:    "arn:aws:acm-pca:us-east-1:account:certificate-authority/12345678-1234-1234-1234-123456789012",
					},
					Status: issuerapi.AWSPCAIssuerStatus{
						Conditions: []metav1.Condition{
							{
								Type:   issuerapi.ConditionTypeReady,
								Status: metav1.ConditionTrue,
							},
						},
					},
				},
				&v1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "issuer1-credentials",
						Namespace: "ns1",
					},
					Data: map[string][]byte{
						"AWS_ACCESS_KEY_ID":     []byte("ZXhhbXBsZQ=="),
						"AWS_SECRET_ACCESS_KEY": []byte("ZXhhbXBsZQ=="),
					},
				},
			},
			expectedReadyConditionStatus: cmmeta.ConditionFalse,
			expectedReadyConditionReason: cmapi.CertificateRequestReasonFailed,
			expectedError:                false,
			mockProvisioner:              generateMockGetProvisioner(&fakeProvisioner{signErr: errors.New("Sign Failure")}, nil),
		},
		"pending-sign-in-progress": {
			name: types.NamespacedName{Namespace: "ns1", Name: "cr1"},
			objects: []client.Object{
				cmgen.CertificateRequest(
					"cr1",
					cmgen.SetCertificateRequestNamespace("ns1"),
					cmgen.SetCertificateRequestIssuer(cmmeta.IssuerReference{
						Name:  "issuer1",
						Group: issuerapi.GroupVersion.Group,
						Kind:  "AWSPCAIssuer",
					}),
					cmgen.SetCertificateRequestStatusCondition(cmapi.CertificateRequestCondition{
						Type:   cmapi.CertificateRequestConditionReady,
						Status: cmmeta.ConditionUnknown,
					}),
				),
				&issuerapi.AWSPCAIssuer{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "issuer1",
						Namespace: "ns1",
					},
					Spec: issuerapi.AWSPCAIssuerSpec{
						SecretRef: issuerapi.AWSCredentialsSecretReference{
							SecretReference: v1.SecretReference{
								Name:      "issuer1-credentials",
								Namespace: "ns1",
							},
						},
						Region: "us-east-1",
						Arn:    "arn:aws:acm-pca:us-east-1:account:certificate-authority/12345678-1234-1234-1234-123456789012",
					},
					Status: issuerapi.AWSPCAIssuerStatus{
						Conditions: []metav1.Condition{
							{
								Type:   issuerapi.ConditionTypeReady,
								Status: metav1.ConditionTrue,
							},
						},
					},
				},
				&v1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "issuer1-credentials",
						Namespace: "ns1",
					},
					Data: map[string][]byte{
						"AWS_ACCESS_KEY_ID":     []byte("ZXhhbXBsZQ=="),
						"AWS_SECRET_ACCESS_KEY": []byte("ZXhhbXBsZQ=="),
					},
				},
			},
			expectedSignResult:           ctrl.Result{Requeue: true},
			expectedGetResult:            ctrl.Result{Requeue: true},
			expectedReadyConditionStatus: cmmeta.ConditionFalse,
			expectedReadyConditionReason: cmapi.CertificateRequestReasonPending,
			expectedError:                false,
			expectNoCertArn:              true,
			mockProvisioner:              generateMockGetProvisioner(&fakeProvisioner{signErr: &acmpcatypes.RequestInProgressException{}}, nil),
		},
		"failure-namespaced-issuer-missing-does-not-use-cluster-issuer": {
			name: types.NamespacedName{Namespace: "ns1", Name: "cr1"},
			objects: []client.Object{
				cmgen.CertificateRequest(
					"cr1",
					cmgen.SetCertificateRequestNamespace("ns1"),
					cmgen.SetCertificateRequestIssuer(cmmeta.IssuerReference{
						Name:  "shared",
						Group: issuerapi.GroupVersion.Group,
						Kind:  "AWSPCAIssuer",
					}),
					cmgen.SetCertificateRequestStatusCondition(cmapi.CertificateRequestCondition{
						Type:   cmapi.CertificateRequestConditionReady,
						Status: cmmeta.ConditionUnknown,
					}),
				),
				&issuerapi.AWSPCAClusterIssuer{
					ObjectMeta: metav1.ObjectMeta{
						Name: "shared",
					},
					Spec: issuerapi.AWSPCAIssuerSpec{
						Region: "us-east-1",
						Arn:    "arn:aws:acm-pca:us-east-1:account:certificate-authority/12345678-1234-1234-1234-123456789012",
					},
					Status: issuerapi.AWSPCAIssuerStatus{
						Conditions: []metav1.Condition{
							{
								Type:   issuerapi.ConditionTypeReady,
								Status: metav1.ConditionTrue,
							},
						},
					},
				},
			},
			expectedReadyConditionStatus: cmmeta.ConditionFalse,
			expectedReadyConditionReason: cmapi.CertificateRequestReasonPending,
			expectedError:                true,
			mockProvisioner:              generateMockGetProvisioner(&fakeProvisioner{caCert: []byte("cacert"), cert: []byte("cert")}, nil),
		},
		"failure-cluster-issuer-missing-does-not-use-namespaced-issuer": {
			name: types.NamespacedName{Namespace: "ns1", Name: "cr1"},
			objects: []client.Object{
				cmgen.CertificateRequest(
					"cr1",
					cmgen.SetCertificateRequestNamespace("ns1"),
					cmgen.SetCertificateRequestIssuer(cmmeta.IssuerReference{
						Name:  "shared",
						Group: issuerapi.GroupVersion.Group,
						Kind:  "AWSPCAClusterIssuer",
					}),
					cmgen.SetCertificateRequestStatusCondition(cmapi.CertificateRequestCondition{
						Type:   cmapi.CertificateRequestConditionReady,
						Status: cmmeta.ConditionUnknown,
					}),
				),
				&issuerapi.AWSPCAIssuer{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "shared",
						Namespace: "ns1",
					},
					Spec: issuerapi.AWSPCAIssuerSpec{
						Region: "us-east-1",
						Arn:    "arn:aws:acm-pca:us-east-1:account:certificate-authority/12345678-1234-1234-1234-123456789012",
					},
					Status: issuerapi.AWSPCAIssuerStatus{
						Conditions: []metav1.Condition{
							{
								Type:   issuerapi.ConditionTypeReady,
								Status: metav1.ConditionTrue,
							},
						},
					},
				},
			},
			expectedReadyConditionStatus: cmmeta.ConditionFalse,
			expectedReadyConditionReason: cmapi.CertificateRequestReasonPending,
			expectedError:                true,
			mockProvisioner:              generateMockGetProvisioner(&fakeProvisioner{caCert: []byte("cacert"), cert: []byte("cert")}, nil),
		},
		"failure-unsupported-kind": {
			name: types.NamespacedName{Namespace: "ns1", Name: "cr1"},
			objects: []client.Object{
				cmgen.CertificateRequest(
					"cr1",
					cmgen.SetCertificateRequestNamespace("ns1"),
					cmgen.SetCertificateRequestIssuer(cmmeta.IssuerReference{
						Name:  "issuer1",
						Group: issuerapi.GroupVersion.Group,
						Kind:  "Issuer",
					}),
					cmgen.SetCertificateRequestStatusCondition(cmapi.CertificateRequestCondition{
						Type:   cmapi.CertificateRequestConditionReady,
						Status: cmmeta.ConditionUnknown,
					}),
				),
				&issuerapi.AWSPCAIssuer{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "issuer1",
						Namespace: "ns1",
					},
					Spec: issuerapi.AWSPCAIssuerSpec{
						Region: "us-east-1",
						Arn:    "arn:aws:acm-pca:us-east-1:account:certificate-authority/12345678-1234-1234-1234-123456789012",
					},
					Status: issuerapi.AWSPCAIssuerStatus{
						Conditions: []metav1.Condition{
							{
								Type:   issuerapi.ConditionTypeReady,
								Status: metav1.ConditionTrue,
							},
						},
					},
				},
			},
			expectedReadyConditionStatus: cmmeta.ConditionFalse,
			expectedReadyConditionReason: cmapi.CertificateRequestReasonFailed,
			expectedError:                false,
			mockProvisioner:              generateMockGetProvisioner(&fakeProvisioner{caCert: []byte("cacert"), cert: []byte("cert")}, nil),
		},
	}

	scheme := runtime.NewScheme()
	require.NoError(t, issuerapi.AddToScheme(scheme))
	require.NoError(t, cmapi.AddToScheme(scheme))
	require.NoError(t, v1.AddToScheme(scheme))

	fakeClock := clocktesting.NewFakeClock(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			fakeClient := fake.NewClientBuilder().
				WithScheme(scheme).
				WithObjects(tc.objects...).
				WithStatusSubresource(tc.objects...).
				Build()
			controller := CertificateRequestReconciler{
				Client:            fakeClient,
				Log:               logrtesting.NewTestLogger(t),
				Scheme:            scheme,
				Recorder:          record.NewFakeRecorder(10),
				CredentialOptions: awspca.CredentialOptions{IssuerAmbientCredentials: true},
				Clock:             fakeClock,
			}

			ctx := context.TODO()

			if tc.mockProvisioner != nil {
				GetProvisioner = func(ctx context.Context, c client.Client, iss issuerapi.GenericIssuer, opts awspca.CredentialOptions) (awspca.GenericProvisioner, error) {
					assert.Equal(t, controller.CredentialOptions, opts)
					return tc.mockProvisioner(ctx, c, iss, opts)
				}
				t.Cleanup(awspca.ClearProvisioners)
			}

			result, signErr := controller.Reconcile(ctx, reconcile.Request{NamespacedName: tc.name})
			assert.Equal(t, tc.expectedSignResult, result, "Unexpected sign result")

			result, getErr := controller.Reconcile(ctx, reconcile.Request{NamespacedName: tc.name})
			assert.Equal(t, tc.expectedGetResult, result, "Unexpected get result")

			if tc.expectedTemplate != "" {
				p, _ := GetProvisioner(ctx, fakeClient, nil, controller.CredentialOptions)
				assert.Equal(t, tc.expectedTemplate, p.(*fakeProvisioner).pcaTemplateName)
			}

			if tc.expectedError && (signErr == nil && getErr == nil) {
				assert.Fail(t, "Expected an error but got none")
			}

			var cr cmapi.CertificateRequest
			err := fakeClient.Get(ctx, tc.name, &cr)
			require.NoError(t, err, "unexpected error from fake client")
			if err == nil {
				if tc.expectedReadyConditionStatus != "" {
					assertCertificateRequestHasReadyCondition(t, tc.expectedReadyConditionStatus, tc.expectedReadyConditionReason, &cr)
				}
				if tc.expectNoCertArn {
					assert.NotContains(t, cr.GetAnnotations(), certificateArnAnnotation)
				}
				if tc.expectedCertificate != nil {
					assert.Equal(t, tc.expectedCertificate, cr.Status.Certificate)
				}
				if tc.expectedCACertificate != nil {
					assert.Equal(t, tc.expectedCACertificate, cr.Status.CA)
				}
				if tc.expectedReadyConditionReason == cmapi.CertificateRequestReasonFailed {
					if assert.NotNil(t, cr.Status.FailureTime, "FailureTime must be set on a failed CertificateRequest") {
						assert.True(t, fakeClock.Now().Equal(cr.Status.FailureTime.Time), "unexpected FailureTime")
					}
				} else {
					assert.Nil(t, cr.Status.FailureTime, "FailureTime must only be set on a failed CertificateRequest")
				}
			}
		})
	}
}

func assertCertificateRequestHasReadyCondition(t *testing.T, status cmmeta.ConditionStatus, reason string, cr *cmapi.CertificateRequest) {
	condition := cmutil.GetCertificateRequestCondition(cr, cmapi.CertificateRequestConditionReady)
	if !assert.NotNil(t, condition, "Ready condition not found") {
		return
	}
	assert.Equal(t, status, condition.Status, "unexpected condition status")
	validReasons := sets.NewString(
		cmapi.CertificateRequestReasonFailed,
		cmapi.CertificateRequestReasonIssued,
		cmapi.CertificateRequestReasonPending,
	)
	assert.Contains(t, validReasons, reason, "unexpected condition reason")
	assert.Equal(t, reason, condition.Reason, "unexpected condition reason")
}

func TestCertificateRequestReconcile_UpdateConflict(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, issuerapi.AddToScheme(scheme))
	require.NoError(t, cmapi.AddToScheme(scheme))
	require.NoError(t, v1.AddToScheme(scheme))

	objects := []client.Object{
		cmgen.CertificateRequest(
			"cr1",
			cmgen.SetCertificateRequestNamespace("ns1"),
			cmgen.SetCertificateRequestIssuer(cmmeta.IssuerReference{
				Name:  "issuer1",
				Group: issuerapi.GroupVersion.Group,
				Kind:  "AWSPCAIssuer",
			}),
			cmgen.SetCertificateRequestStatusCondition(cmapi.CertificateRequestCondition{
				Type:   cmapi.CertificateRequestConditionReady,
				Status: cmmeta.ConditionUnknown,
			}),
		),
		&issuerapi.AWSPCAIssuer{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "issuer1",
				Namespace: "ns1",
			},
			Spec: issuerapi.AWSPCAIssuerSpec{
				Region: "us-east-1",
				Arn:    "arn:aws:acm-pca:us-east-1:account:certificate-authority/12345678-1234-1234-1234-123456789012",
			},
			Status: issuerapi.AWSPCAIssuerStatus{
				Conditions: []metav1.Condition{
					{Type: issuerapi.ConditionTypeReady, Status: metav1.ConditionTrue},
				},
			},
		},
	}

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(objects...).
		WithStatusSubresource(objects...).
		WithInterceptorFuncs(interceptor.Funcs{
			Update: func(ctx context.Context, client client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
				return apierrors.NewConflict(cmapi.Resource("certificaterequests"), "cr1", errors.New("conflict"))
			},
		}).
		Build()

	controller := CertificateRequestReconciler{
		Client:   fakeClient,
		Log:      logrtesting.NewTestLogger(t),
		Scheme:   scheme,
		Recorder: record.NewFakeRecorder(10),
		Clock:    clocktesting.NewFakeClock(time.Now()),
	}

	GetProvisioner = generateMockGetProvisioner(&fakeProvisioner{cert: []byte("cert"), caCert: []byte("cacert")}, nil)
	t.Cleanup(awspca.ClearProvisioners)

	result, err := controller.Reconcile(context.TODO(), reconcile.Request{
		NamespacedName: types.NamespacedName{Namespace: "ns1", Name: "cr1"},
	})

	assert.NoError(t, err, "conflict should not return an error")
	assert.True(t, result.Requeue, "conflict should trigger requeue")
}

func issuedAtTestObjects(annotations map[string]string) []client.Object {
	return []client.Object{
		cmgen.CertificateRequest(
			"cr1",
			cmgen.SetCertificateRequestNamespace("ns1"),
			cmgen.SetCertificateRequestIssuer(cmmeta.IssuerReference{
				Name:  "issuer1",
				Group: issuerapi.GroupVersion.Group,
				Kind:  "AWSPCAIssuer",
			}),
			cmgen.SetCertificateRequestStatusCondition(cmapi.CertificateRequestCondition{
				Type:   cmapi.CertificateRequestConditionReady,
				Status: cmmeta.ConditionUnknown,
			}),
			cmgen.AddCertificateRequestAnnotations(annotations),
		),
		&issuerapi.AWSPCAIssuer{
			ObjectMeta: metav1.ObjectMeta{Name: "issuer1", Namespace: "ns1"},
			Spec: issuerapi.AWSPCAIssuerSpec{
				Region: "us-east-1",
				Arn:    "arn:aws:acm-pca:us-east-1:account:certificate-authority/12345678-1234-1234-1234-123456789012",
			},
			Status: issuerapi.AWSPCAIssuerStatus{
				Conditions: []metav1.Condition{{Type: issuerapi.ConditionTypeReady, Status: metav1.ConditionTrue}},
			},
		},
	}
}

func TestCertificateRequestReconcile_IssuedAt(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, issuerapi.AddToScheme(scheme))
	require.NoError(t, cmapi.AddToScheme(scheme))
	require.NoError(t, v1.AddToScheme(scheme))

	start := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	name := types.NamespacedName{Namespace: "ns1", Name: "cr1"}

	newController := func(t *testing.T, objects []client.Object, p *fakeProvisioner, fakeClock *clocktesting.FakeClock) (CertificateRequestReconciler, client.Client) {
		fakeClient := fake.NewClientBuilder().
			WithScheme(scheme).
			WithObjects(objects...).
			WithStatusSubresource(objects...).
			Build()
		GetProvisioner = generateMockGetProvisioner(p, nil)
		t.Cleanup(awspca.ClearProvisioners)
		return CertificateRequestReconciler{
			Client:            fakeClient,
			Log:               logrtesting.NewTestLogger(t),
			Scheme:            scheme,
			Recorder:          record.NewFakeRecorder(10),
			CredentialOptions: awspca.CredentialOptions{IssuerAmbientCredentials: true},
			Clock:             fakeClock,
		}, fakeClient
	}

	t.Run("retries reuse the first issue time", func(t *testing.T) {
		fakeClock := clocktesting.NewFakeClock(start)
		p := &fakeProvisioner{signErr: &acmpcatypes.RequestInProgressException{}}
		controller, fakeClient := newController(t, issuedAtTestObjects(nil), p, fakeClock)

		for range 3 {
			result, err := controller.Reconcile(context.TODO(), reconcile.Request{NamespacedName: name})
			require.NoError(t, err)
			assert.Equal(t, ctrl.Result{Requeue: true}, result)
			fakeClock.Step(30 * time.Second)
		}

		require.Len(t, p.issuedAts, 3)
		for _, issuedAt := range p.issuedAts {
			assert.True(t, start.Equal(issuedAt), "expected %s, got %s", start, issuedAt)
		}

		var cr cmapi.CertificateRequest
		require.NoError(t, fakeClient.Get(context.TODO(), name, &cr))
		assert.Equal(t, start.Format(time.RFC3339), cr.GetAnnotations()[issuedAtAnnotation])
	})

	t.Run("issued in the same reconcile", func(t *testing.T) {
		fakeClock := clocktesting.NewFakeClock(start)
		p := &fakeProvisioner{cert: []byte("cert"), caCert: []byte("cacert")}
		controller, fakeClient := newController(t, issuedAtTestObjects(nil), p, fakeClock)

		result, err := controller.Reconcile(context.TODO(), reconcile.Request{NamespacedName: name})
		require.NoError(t, err)
		assert.Equal(t, ctrl.Result{}, result)

		var cr cmapi.CertificateRequest
		require.NoError(t, fakeClient.Get(context.TODO(), name, &cr))
		assertCertificateRequestHasReadyCondition(t, cmmeta.ConditionTrue, cmapi.CertificateRequestReasonIssued, &cr)
		assert.Equal(t, []byte("cert"), cr.Status.Certificate)
		assert.Equal(t, start.Format(time.RFC3339), cr.GetAnnotations()[issuedAtAnnotation])
		assert.Equal(t, "arn", cr.GetAnnotations()[certificateArnAnnotation])
	})

	failureCases := map[string]struct {
		annotations map[string]string
		elapsed     time.Duration
	}{
		"retry window closed": {
			annotations: map[string]string{issuedAtAnnotation: start.Format(time.RFC3339)},
			elapsed:     issueRetryWindow,
		},
		"invalid issued-at annotation": {
			annotations: map[string]string{issuedAtAnnotation: "not-a-time"},
		},
	}
	for caseName, tc := range failureCases {
		t.Run(caseName, func(t *testing.T) {
			fakeClock := clocktesting.NewFakeClock(start.Add(tc.elapsed))
			p := &fakeProvisioner{cert: []byte("cert"), caCert: []byte("cacert")}
			controller, fakeClient := newController(t, issuedAtTestObjects(tc.annotations), p, fakeClock)

			result, err := controller.Reconcile(context.TODO(), reconcile.Request{NamespacedName: name})
			require.NoError(t, err)
			assert.Equal(t, ctrl.Result{}, result)
			assert.Empty(t, p.issuedAts, "Sign must not be called")

			var cr cmapi.CertificateRequest
			require.NoError(t, fakeClient.Get(context.TODO(), name, &cr))
			assertCertificateRequestHasReadyCondition(t, cmmeta.ConditionFalse, cmapi.CertificateRequestReasonFailed, &cr)
		})
	}

	t.Run("retry just inside the window still signs", func(t *testing.T) {
		fakeClock := clocktesting.NewFakeClock(start.Add(issueRetryWindow - time.Second))
		p := &fakeProvisioner{cert: []byte("cert"), caCert: []byte("cacert")}
		annotations := map[string]string{issuedAtAnnotation: start.Format(time.RFC3339)}
		controller, _ := newController(t, issuedAtTestObjects(annotations), p, fakeClock)

		_, err := controller.Reconcile(context.TODO(), reconcile.Request{NamespacedName: name})
		require.NoError(t, err)
		require.Len(t, p.issuedAts, 1)
		assert.True(t, start.Equal(p.issuedAts[0]))
	})
}
