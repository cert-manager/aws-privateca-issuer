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
	pcaTemplateName string
	signCalls       int
	getArns         []string
	onSign          func()
}

func (p *fakeProvisioner) Sign(ctx context.Context, cr *cmapi.CertificateRequest, pcaTemplateName string, log logr.Logger) (string, error) {
	p.pcaTemplateName = pcaTemplateName
	p.signCalls++
	if p.onSign != nil {
		p.onSign()
	}
	if p.signErr != nil {
		return "", p.signErr
	}
	return "arn", nil
}

func (p *fakeProvisioner) Get(ctx context.Context, cr *cmapi.CertificateRequest, certArn string, log logr.Logger) ([]byte, []byte, error) {
	p.getArns = append(p.getArns, certArn)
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
			expectedSignResult:           ctrl.Result{Requeue: true},
			expectedGetResult:            ctrl.Result{},
			expectedReadyConditionStatus: cmmeta.ConditionTrue,
			expectedReadyConditionReason: cmapi.CertificateRequestReasonIssued,
			expectedError:                false,
			expectedCertificate:          []byte("cert"),
			expectedCACertificate:        []byte("cacert"),
			mockProvisioner:              generateMockGetProvisioner(&fakeProvisioner{caCert: []byte("cacert"), cert: []byte("cert")}, nil),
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
			expectedSignResult:           ctrl.Result{Requeue: true},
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
			expectedSignResult:           ctrl.Result{Requeue: true},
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

func newArnRecordTestObjects(crOpts ...cmgen.CertificateRequestModifier) []client.Object {
	opts := append([]cmgen.CertificateRequestModifier{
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
	}, crOpts...)
	return []client.Object{
		cmgen.CertificateRequest("cr1", opts...),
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
}

func newArnRecordTestController(t *testing.T, fakeClient client.Client, scheme *runtime.Scheme, p *fakeProvisioner) CertificateRequestReconciler {
	GetProvisioner = generateMockGetProvisioner(p, nil)
	t.Cleanup(awspca.ClearProvisioners)
	return CertificateRequestReconciler{
		Client:   fakeClient,
		Log:      logrtesting.NewTestLogger(t),
		Scheme:   scheme,
		Recorder: record.NewFakeRecorder(10),
		Clock:    clocktesting.NewFakeClock(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)),
	}
}

func newArnRecordTestScheme(t *testing.T) *runtime.Scheme {
	scheme := runtime.NewScheme()
	require.NoError(t, issuerapi.AddToScheme(scheme))
	require.NoError(t, cmapi.AddToScheme(scheme))
	require.NoError(t, v1.AddToScheme(scheme))
	return scheme
}

func TestCertificateRequestReconcile_ConcurrentMetadataEditDoesNotCauseResign(t *testing.T) {
	scheme := newArnRecordTestScheme(t)
	objects := newArnRecordTestObjects()
	nn := types.NamespacedName{Namespace: "ns1", Name: "cr1"}
	ctx := context.TODO()

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(objects...).
		WithStatusSubresource(objects...).
		WithInterceptorFuncs(interceptor.Funcs{
			Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
				if _, ok := obj.(*cmapi.CertificateRequest); ok {
					t.Errorf("CertificateRequest metadata/spec must not be updated by the controller")
				}
				return c.Update(ctx, obj, opts...)
			},
		}).
		Build()

	p := &fakeProvisioner{cert: []byte("cert"), caCert: []byte("cacert")}
	// Edit the CR between the controller's Get and its status write.
	p.onSign = func() {
		tenantEdit := &cmapi.CertificateRequest{}
		require.NoError(t, fakeClient.Get(ctx, nn, tenantEdit))
		base := client.MergeFrom(tenantEdit.DeepCopy())
		tenantEdit.Labels = map[string]string{"x": fmt.Sprintf("%d", time.Now().UnixNano())}
		require.NoError(t, fakeClient.Patch(ctx, tenantEdit, base))
	}
	controller := newArnRecordTestController(t, fakeClient, scheme, p)

	result, err := controller.Reconcile(ctx, reconcile.Request{NamespacedName: nn})
	require.NoError(t, err)
	assert.Equal(t, ctrl.Result{Requeue: true}, result)

	var cr cmapi.CertificateRequest
	require.NoError(t, fakeClient.Get(ctx, nn, &cr))
	cond := cmutil.GetCertificateRequestCondition(&cr, CertificateArnConditionType)
	if assert.NotNil(t, cond, "issued certificate ARN must be recorded in status") {
		assert.Equal(t, cmmeta.ConditionTrue, cond.Status)
		assert.Equal(t, "arn", cond.Message)
	}
	assert.Equal(t, "arn", cr.GetAnnotations()[CertificateArnAnnotation],
		"ARN should also be copied to the informational annotation")

	result, err = controller.Reconcile(ctx, reconcile.Request{NamespacedName: nn})
	require.NoError(t, err)
	assert.Equal(t, ctrl.Result{}, result)

	assert.Equal(t, 1, p.signCalls, "certificate must be issued exactly once")
	assert.Equal(t, []string{"arn"}, p.getArns)

	require.NoError(t, fakeClient.Get(ctx, nn, &cr))
	assertCertificateRequestHasReadyCondition(t, cmmeta.ConditionTrue, cmapi.CertificateRequestReasonIssued, &cr)
	assert.Equal(t, []byte("cert"), cr.Status.Certificate)
	assert.NotNil(t, cmutil.GetCertificateRequestCondition(&cr, CertificateArnConditionType),
		"ARN condition must be preserved once the request is Ready")
}

func TestCertificateRequestReconcile_IgnoresCertificateArnAnnotation(t *testing.T) {
	scheme := newArnRecordTestScheme(t)
	objects := newArnRecordTestObjects(
		cmgen.AddCertificateRequestAnnotations(map[string]string{
			"aws-privateca-issuer/certificate-arn": "arn:aws:acm-pca:us-east-1:account:certificate-authority/other/certificate/someone-elses",
		}),
	)
	nn := types.NamespacedName{Namespace: "ns1", Name: "cr1"}
	ctx := context.TODO()

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(objects...).
		WithStatusSubresource(objects...).
		Build()

	p := &fakeProvisioner{cert: []byte("cert"), caCert: []byte("cacert")}
	controller := newArnRecordTestController(t, fakeClient, scheme, p)

	for i := 0; i < 2; i++ {
		_, err := controller.Reconcile(ctx, reconcile.Request{NamespacedName: nn})
		require.NoError(t, err)
	}

	assert.Equal(t, 1, p.signCalls)
	assert.Equal(t, []string{"arn"}, p.getArns, "only the ARN recorded in status may be fetched")
}

func TestCertificateRequestReconcile_RecordArnFailureReturnsError(t *testing.T) {
	scheme := newArnRecordTestScheme(t)
	objects := newArnRecordTestObjects()
	nn := types.NamespacedName{Namespace: "ns1", Name: "cr1"}

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(objects...).
		WithStatusSubresource(objects...).
		WithInterceptorFuncs(interceptor.Funcs{
			SubResourcePatch: func(ctx context.Context, c client.Client, subResourceName string, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
				return apierrors.NewServiceUnavailable("apiserver unavailable")
			},
		}).
		Build()

	p := &fakeProvisioner{cert: []byte("cert"), caCert: []byte("cacert")}
	controller := newArnRecordTestController(t, fakeClient, scheme, p)

	_, err := controller.Reconcile(context.TODO(), reconcile.Request{NamespacedName: nn})
	assert.Error(t, err)
}

func TestCertificateRequestReconcile_AnnotationWriteFailureIsIgnored(t *testing.T) {
	scheme := newArnRecordTestScheme(t)
	objects := newArnRecordTestObjects()
	nn := types.NamespacedName{Namespace: "ns1", Name: "cr1"}
	ctx := context.TODO()

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(objects...).
		WithStatusSubresource(objects...).
		WithInterceptorFuncs(interceptor.Funcs{
			Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
				if _, ok := obj.(*cmapi.CertificateRequest); ok {
					return apierrors.NewForbidden(cmapi.Resource("certificaterequests"), "cr1", errors.New("patch not allowed"))
				}
				return c.Patch(ctx, obj, patch, opts...)
			},
		}).
		Build()

	p := &fakeProvisioner{cert: []byte("cert"), caCert: []byte("cacert")}
	controller := newArnRecordTestController(t, fakeClient, scheme, p)

	result, err := controller.Reconcile(ctx, reconcile.Request{NamespacedName: nn})
	require.NoError(t, err)
	assert.Equal(t, ctrl.Result{Requeue: true}, result)

	result, err = controller.Reconcile(ctx, reconcile.Request{NamespacedName: nn})
	require.NoError(t, err)
	assert.Equal(t, ctrl.Result{}, result)

	assert.Equal(t, 1, p.signCalls)
	var cr cmapi.CertificateRequest
	require.NoError(t, fakeClient.Get(ctx, nn, &cr))
	assertCertificateRequestHasReadyCondition(t, cmmeta.ConditionTrue, cmapi.CertificateRequestReasonIssued, &cr)
	assert.NotContains(t, cr.GetAnnotations(), CertificateArnAnnotation)
}
