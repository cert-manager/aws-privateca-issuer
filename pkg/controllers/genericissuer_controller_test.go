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
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	awspca "github.com/cert-manager/aws-privateca-issuer/pkg/aws"
	logrtesting "github.com/go-logr/logr/testing"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	issuerapi "github.com/cert-manager/aws-privateca-issuer/pkg/api/v1beta1"
)

const (
	ClusterIssuer = "ClusterIssuer"
)

func TestIssuerReconcile(t *testing.T) {
	origAWSDefaultRegion := awsDefaultRegion
	awsDefaultRegion = ""
	t.Cleanup(func() { awsDefaultRegion = origAWSDefaultRegion })

	sts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// STS sends the request ID in both the header and the body; newer SDKs read it from the header
		w.Header().Set("X-Amzn-Requestid", "req-1")
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `<ErrorResponse><Error><Type>Sender</Type><Code>AccessDenied</Code>`+
			`<Message>Not authorized</Message></Error><RequestId>req-1</RequestId></ErrorResponse>`)
	}))
	t.Cleanup(sts.Close)
	t.Setenv("AWS_ENDPOINT_URL_STS", sts.URL)

	type testCase struct {
		kind                         string
		name                         types.NamespacedName
		objects                      []client.Object
		expectedResult               ctrl.Result
		expectedError                error
		expectedReadyConditionStatus metav1.ConditionStatus
		credentialOptions            awspca.CredentialOptions
		getCallerIdentity            bool
		expectedErrorContains        string
		expectedReadyMessage         string
	}

	tests := map[string]testCase{
		"success-issuer-ambient-allowed": {
			name: types.NamespacedName{Namespace: "ns1", Name: "issuer1"},
			objects: []client.Object{
				&issuerapi.AWSPCAIssuer{ObjectMeta: metav1.ObjectMeta{Name: "issuer1", Namespace: "ns1"}, Spec: issuerapi.AWSPCAIssuerSpec{
					Region: "us-east-1",
					Arn:    "arn:aws:acm-pca:us-east-1:account:certificate-authority/12345678-1234-1234-1234-123456789012",
				}},
			},
			credentialOptions:            awspca.CredentialOptions{IssuerAmbientCredentials: true},
			expectedReadyConditionStatus: metav1.ConditionTrue,
		},
		"failure-service-account-token": {
			name: types.NamespacedName{Namespace: "ns1", Name: "issuer1"},
			objects: []client.Object{
				&issuerapi.AWSPCAIssuer{ObjectMeta: metav1.ObjectMeta{Name: "issuer1", Namespace: "ns1"}, Spec: issuerapi.AWSPCAIssuerSpec{
					Region:            "us-east-1",
					Arn:               "arn:aws:acm-pca:us-east-1:account:certificate-authority/12345678-1234-1234-1234-123456789012",
					Role:              "arn:aws:iam::123456789012:role/pca-issuer",
					ServiceAccountRef: &issuerapi.ServiceAccountRef{Name: "missing"},
				}},
			},
			getCallerIdentity:            true,
			expectedErrorContains:        "failed to request token for ServiceAccount ns1/missing",
			expectedReadyConditionStatus: metav1.ConditionFalse,
		},
		"failure-sts-error-status-omits-request-id": {
			name: types.NamespacedName{Namespace: "ns1", Name: "issuer1"},
			objects: []client.Object{
				&issuerapi.AWSPCAIssuer{ObjectMeta: metav1.ObjectMeta{Name: "issuer1", Namespace: "ns1"}, Spec: issuerapi.AWSPCAIssuerSpec{
					Region:    "us-east-1",
					Arn:       "arn:aws:acm-pca:us-east-1:account:certificate-authority/12345678-1234-1234-1234-123456789012",
					SecretRef: issuerapi.AWSCredentialsSecretReference{SecretReference: v1.SecretReference{Name: "creds", Namespace: "ns1"}},
				}},
				&v1.Secret{
					ObjectMeta: metav1.ObjectMeta{Name: "creds", Namespace: "ns1"},
					Data:       map[string][]byte{"AWS_ACCESS_KEY_ID": []byte("id"), "AWS_SECRET_ACCESS_KEY": []byte("secret")},
				},
			},
			getCallerIdentity:            true,
			expectedErrorContains:        "req-1",
			expectedReadyConditionStatus: metav1.ConditionFalse,
			expectedReadyMessage:         "AccessDenied: Not authorized",
		},
		"success-with-secret-selector": {
			name: types.NamespacedName{Namespace: "ns1", Name: "issuer1"},
			objects: []client.Object{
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
							SecretAccessKeySelector: v1.SecretKeySelector{
								Key: "fake-secret-access-key",
							},
							AccessKeyIDSelector: v1.SecretKeySelector{
								Key: "fake-access-key-id",
							},
						},
						Region: "us-east-1",
						Arn:    "arn:aws:acm-pca:us-east-1:account:certificate-authority/12345678-1234-1234-1234-123456789012",
					},
					Status: issuerapi.AWSPCAIssuerStatus{
						Conditions: []metav1.Condition{
							{
								Type:   issuerapi.ConditionTypeReady,
								Status: metav1.ConditionUnknown,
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
						"fake-access-key-id":     []byte("ZXhhbXBsZQ=="),
						"fake-secret-access-key": []byte("ZXhhbXBsZQ=="),
					},
				},
			},
			expectedReadyConditionStatus: metav1.ConditionTrue,
			expectedResult:               ctrl.Result{},
		},
		"success-issuer": {
			name: types.NamespacedName{Namespace: "ns1", Name: "issuer1"},
			objects: []client.Object{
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
								Status: metav1.ConditionUnknown,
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
			expectedReadyConditionStatus: metav1.ConditionTrue,
			expectedResult:               ctrl.Result{},
		},
		"success-cluster-issuer": {
			kind: ClusterIssuer,
			name: types.NamespacedName{Name: "clusterissuer1"},
			objects: []client.Object{
				&issuerapi.AWSPCAClusterIssuer{
					ObjectMeta: metav1.ObjectMeta{
						Name: "clusterissuer1",
					},
					Spec: issuerapi.AWSPCAIssuerSpec{
						SecretRef: issuerapi.AWSCredentialsSecretReference{
							SecretReference: v1.SecretReference{
								Name:      "clusterissuer1-credentials",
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
								Status: metav1.ConditionUnknown,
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
			expectedReadyConditionStatus: metav1.ConditionTrue,
			expectedResult:               ctrl.Result{},
		},
		"failure-issuer-no-region-specified": {
			name: types.NamespacedName{Namespace: "ns1", Name: "issuer1"},
			objects: []client.Object{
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
						Arn: "arn:aws:acm-pca:us-east-1:account:certificate-authority/12345678-1234-1234-1234-123456789012",
					},
					Status: issuerapi.AWSPCAIssuerStatus{
						Conditions: []metav1.Condition{
							{
								Type:   issuerapi.ConditionTypeReady,
								Status: metav1.ConditionUnknown,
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
			expectedReadyConditionStatus: metav1.ConditionFalse,
			expectedError:                errNoRegionInSpec,
			expectedResult:               ctrl.Result{},
		},
		"failure-issuer-no-arn-specified": {
			name: types.NamespacedName{Namespace: "ns1", Name: "issuer1"},
			objects: []client.Object{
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
					},
					Status: issuerapi.AWSPCAIssuerStatus{
						Conditions: []metav1.Condition{
							{
								Type:   issuerapi.ConditionTypeReady,
								Status: metav1.ConditionUnknown,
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
			expectedReadyConditionStatus: metav1.ConditionFalse,
			expectedError:                errNoArnInSpec,
			expectedResult:               ctrl.Result{},
		},
		"failure-issuer-negative-not-before-offset": {
			name: types.NamespacedName{Namespace: "ns1", Name: "issuer1"},
			objects: []client.Object{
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
						Region:          "us-east-1",
						Arn:             "arn:aws:acm-pca:us-east-1:account:certificate-authority/12345678-1234-1234-1234-123456789012",
						NotBeforeOffset: &metav1.Duration{Duration: -30 * time.Second},
					},
					Status: issuerapi.AWSPCAIssuerStatus{
						Conditions: []metav1.Condition{
							{
								Type:   issuerapi.ConditionTypeReady,
								Status: metav1.ConditionUnknown,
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
			expectedReadyConditionStatus: metav1.ConditionFalse,
			expectedError:                errNegativeNotBeforeOffset,
			expectedResult:               ctrl.Result{},
		},
		"failure-issuer-not-before-offset-too-large": {
			name: types.NamespacedName{Namespace: "ns1", Name: "issuer1"},
			objects: []client.Object{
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
						Region:          "us-east-1",
						Arn:             "arn:aws:acm-pca:us-east-1:account:certificate-authority/12345678-1234-1234-1234-123456789012",
						NotBeforeOffset: &metav1.Duration{Duration: 25 * time.Hour},
					},
					Status: issuerapi.AWSPCAIssuerStatus{
						Conditions: []metav1.Condition{
							{
								Type:   issuerapi.ConditionTypeReady,
								Status: metav1.ConditionUnknown,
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
			expectedReadyConditionStatus: metav1.ConditionFalse,
			expectedError:                errLargeNotBeforeOffset,
			expectedResult:               ctrl.Result{},
		},
		"failure-issuer-no-access-key-specified": {
			name: types.NamespacedName{Namespace: "ns1", Name: "issuer1"},
			objects: []client.Object{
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
								Status: metav1.ConditionUnknown,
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
						"AWS_SECRET_ACCESS_KEY": []byte("ZXhhbXBsZQ=="),
					},
				},
			},
			expectedReadyConditionStatus: metav1.ConditionFalse,
			expectedError:                awspca.ErrNoAccessKeyID,
			expectedResult:               ctrl.Result{},
		},
		"failure-issuer-no-access-key-specified-with-selector": {
			name: types.NamespacedName{Namespace: "ns1", Name: "issuer1"},
			objects: []client.Object{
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
							AccessKeyIDSelector: v1.SecretKeySelector{
								Key: "fake-access-key-id",
							},
						},
						Region: "us-east-1",
						Arn:    "arn:aws:acm-pca:us-east-1:account:certificate-authority/12345678-1234-1234-1234-123456789012",
					},
					Status: issuerapi.AWSPCAIssuerStatus{
						Conditions: []metav1.Condition{
							{
								Type:   issuerapi.ConditionTypeReady,
								Status: metav1.ConditionUnknown,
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
			expectedReadyConditionStatus: metav1.ConditionFalse,
			expectedError:                awspca.ErrNoAccessKeyID,
			expectedResult:               ctrl.Result{},
		},
		"failure-issuer-no-secret-access-key-specified": {
			name: types.NamespacedName{Namespace: "ns1", Name: "issuer1"},
			objects: []client.Object{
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
								Status: metav1.ConditionUnknown,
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
						"AWS_ACCESS_KEY_ID": []byte("ZXhhbXBsZQ=="),
					},
				},
			},
			expectedReadyConditionStatus: metav1.ConditionFalse,
			expectedError:                awspca.ErrNoSecretAccessKey,
			expectedResult:               ctrl.Result{},
		},
		"failure-issuer-no-secret-access-key-specified-with-selector": {
			name: types.NamespacedName{Namespace: "ns1", Name: "issuer1"},
			objects: []client.Object{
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
							SecretAccessKeySelector: v1.SecretKeySelector{
								Key: "fake-secret-access-key",
							},
						},
						Region: "us-east-1",
						Arn:    "arn:aws:acm-pca:us-east-1:account:certificate-authority/12345678-1234-1234-1234-123456789012",
					},
					Status: issuerapi.AWSPCAIssuerStatus{
						Conditions: []metav1.Condition{
							{
								Type:   issuerapi.ConditionTypeReady,
								Status: metav1.ConditionUnknown,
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
			expectedReadyConditionStatus: metav1.ConditionFalse,
			expectedError:                awspca.ErrNoSecretAccessKey,
			expectedResult:               ctrl.Result{},
		},
	}

	scheme := runtime.NewScheme()
	require.NoError(t, issuerapi.AddToScheme(scheme))
	require.NoError(t, v1.AddToScheme(scheme))

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			fakeClient := fake.NewClientBuilder().
				WithScheme(scheme).
				WithObjects(tc.objects...).
				WithStatusSubresource(tc.objects...).
				Build()

			controller := GenericIssuerReconciler{
				Client:            fakeClient,
				Log:               logrtesting.NewTestLogger(t),
				Scheme:            scheme,
				Recorder:          record.NewFakeRecorder(10),
				CredentialOptions: tc.credentialOptions,
				GetCallerIdentity: tc.getCallerIdentity,
			}

			var (
				result reconcile.Result
				err    error
				status issuerapi.AWSPCAIssuerStatus
			)

			ctx := context.TODO()

			if tc.kind == ClusterIssuer {
				iss := new(issuerapi.AWSPCAClusterIssuer)

				require.NoError(t, controller.Client.Get(ctx, tc.name, iss))

				result, err = controller.Reconcile(ctx, reconcile.Request{NamespacedName: tc.name}, iss)

				status = iss.Status
			} else {
				iss := new(issuerapi.AWSPCAIssuer)

				require.NoError(t, controller.Client.Get(ctx, tc.name, iss))

				result, err = controller.Reconcile(ctx, reconcile.Request{NamespacedName: tc.name}, iss)

				status = iss.Status
			}

			if tc.expectedError != nil {
				assertErrorIs(t, tc.expectedError, err)
			} else if tc.expectedErrorContains != "" {
				assert.ErrorContains(t, err, tc.expectedErrorContains)
			} else {
				assert.NoError(t, err)
			}

			assert.Equal(t, tc.expectedResult, result, "Unexpected result")

			if tc.expectedReadyConditionStatus != "" {
				assertIssuerHasReadyCondition(t, tc.expectedReadyConditionStatus, &status)
			}
			if tc.expectedReadyMessage != "" {
				assert.Equal(t, tc.expectedReadyMessage, status.Conditions[0].Message)
			}
		})
	}
}

func assertErrorIs(t *testing.T, expectedError, actualError error) {
	if !assert.Error(t, actualError) {
		return
	}
	assert.Equal(t, actualError, expectedError, "Errors do not match!")
}

func assertIssuerHasReadyCondition(t *testing.T, status metav1.ConditionStatus, issuerStatus *issuerapi.AWSPCAIssuerStatus) {
	fmt.Printf("%v", issuerStatus.Conditions)
	assert.Equal(t, status, issuerStatus.Conditions[0].Status, "unexpected condition status")
}

func TestValidateIssuerNotBeforeOffset(t *testing.T) {
	specWithOffset := func(offset time.Duration) *issuerapi.AWSPCAIssuerSpec {
		return &issuerapi.AWSPCAIssuerSpec{
			Arn:             "arn:aws:acm-pca:us-east-1:account:certificate-authority/12345678-1234-1234-1234-123456789012",
			Region:          "us-east-1",
			NotBeforeOffset: &metav1.Duration{Duration: offset},
		}
	}

	tests := map[string]struct {
		offset        time.Duration
		expectedError error
	}{
		"zero":             {0, nil},
		"at the maximum":   {24 * time.Hour, nil},
		"over the maximum": {24*time.Hour + time.Second, errLargeNotBeforeOffset},
		"negative":         {-time.Second, errNegativeNotBeforeOffset},
	}

	assert.EqualError(t, errLargeNotBeforeOffset, "notBeforeOffset in Issuer Spec must not exceed 24h")

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.expectedError, validateIssuer(specWithOffset(tc.offset)))
		})
	}
}

func TestValidateIssuerServiceAccountRef(t *testing.T) {
	spec := &issuerapi.AWSPCAIssuerSpec{Arn: "arn", Region: "us-east-1", Role: "role", ServiceAccountRef: &issuerapi.ServiceAccountRef{Name: "sa"}}
	assert.NoError(t, validateIssuer(spec))
	spec.SecretRef.Name = "creds"
	assert.Equal(t, errServiceAccountAndSecret, validateIssuer(spec))
	spec.SecretRef.Name = ""
	spec.Role = ""
	assert.Equal(t, errServiceAccountNoRole, validateIssuer(spec))
	spec.ServiceAccountRef.Name = ""
	assert.Equal(t, errServiceAccountNoName, validateIssuer(spec))
}
