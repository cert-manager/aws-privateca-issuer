/*
Copyright 2021 The Kubernetes Authors.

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

package aws

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/aws/middleware"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/acmpca"
	acmpcatypes "github.com/aws/aws-sdk-go-v2/service/acmpca/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	injections "github.com/cert-manager/aws-privateca-issuer/pkg/api/injections"
	api "github.com/cert-manager/aws-privateca-issuer/pkg/api/v1beta1"
	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	"github.com/go-logr/logr"
	authv1 "k8s.io/api/authentication/v1"
	core "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const DEFAULT_DURATION = 30 * 24 * 3600

// Sent in place of PCA's own 1h backdate, which can cause constant renewals for short-lived certificates.
const DEFAULT_NOT_BEFORE_OFFSET = 15 * time.Minute

var (
	ErrNoSecretAccessKey = errors.New("no AWS Secret Access Key Found")
	ErrNoAccessKeyID     = errors.New("no AWS Access Key ID Found")
	ErrNamespaceMismatch = errors.New("namespace must match the Issuer's namespace")
	ErrNamespaceRequired = errors.New("namespace is required on an AWSPCAClusterIssuer")
	ErrAmbientDisallowed = errors.New("empty credentials; perhaps you meant to enable ambient credentials?")
	// ErrSecretCredentialsDisabled is returned for an issuer that sets secretRef when the controller runs with
	// --legacy-secret-credentials=false
	ErrSecretCredentialsDisabled = errors.New("secretRef is not supported: AWS access keys from a Secret are deprecated, and the controller runs with --legacy-secret-credentials=false; use serviceAccountRef or ambient credentials")
)

type CredentialOptions struct {
	IssuerAmbientCredentials        bool
	ClusterIssuerAmbientCredentials bool
	// DisableLegacySecretCredentials rejects issuers that set secretRef, so that the controller never reads Secrets.
	// AWS access keys from a Secret are deprecated.
	DisableLegacySecretCredentials bool
}

func (o CredentialOptions) canUseAmbientCredentials(iss api.GenericIssuer) bool {
	switch iss.(type) {
	case *api.AWSPCAClusterIssuer:
		return o.ClusterIssuerAmbientCredentials
	case *api.AWSPCAIssuer:
		return o.IssuerAmbientCredentials
	}
	return false
}

func resolveRefNamespace(iss api.GenericIssuer, namespace string) (string, error) {
	issuerNamespace := iss.GetNamespace()
	namespace = cmp.Or(namespace, issuerNamespace)
	if namespace == "" {
		return "", ErrNamespaceRequired
	}
	if issuerNamespace != "" && namespace != issuerNamespace {
		return "", ErrNamespaceMismatch
	}
	return namespace, nil
}

var collection = new(sync.Map)

// GenericProvisioner abstracts over the Provisioner type for mocking purposes
type GenericProvisioner interface {
	Get(ctx context.Context, cr *cmapi.CertificateRequest, certArn string, log logr.Logger) ([]byte, []byte, error)
	Sign(ctx context.Context, cr *cmapi.CertificateRequest, pcaTemplateName string, log logr.Logger) error
}

// acmPCAClient abstracts over the methods used from acmpca.Client
type acmPCAClient interface {
	acmpca.GetCertificateAPIClient
	DescribeCertificateAuthority(ctx context.Context, params *acmpca.DescribeCertificateAuthorityInput, optFns ...func(*acmpca.Options)) (*acmpca.DescribeCertificateAuthorityOutput, error)
	IssueCertificate(ctx context.Context, params *acmpca.IssueCertificateInput, optFns ...func(*acmpca.Options)) (*acmpca.IssueCertificateOutput, error)
}

// PCAProvisioner contains logic for issuing PCA certificates
type PCAProvisioner struct {
	pcaClient        acmPCAClient
	arn              string
	signingAlgorithm *acmpcatypes.SigningAlgorithm
	clock            func() time.Time
	notBeforeOffset  *metav1.Duration
}

func GetConfig(ctx context.Context, client client.Client, iss api.GenericIssuer, opts CredentialOptions) (aws.Config, error) {
	cfg, err := LoadConfig(ctx, client, iss, opts)

	if err != nil {
		return aws.Config{}, err
	}

	cfg.Retryer = func() aws.Retryer {
		return retry.AddWithErrorCodes(retry.NewStandard(), (*acmpcatypes.RequestInProgressException)(nil).ErrorCode())
	}

	return cfg, nil
}

func LoadConfig(ctx context.Context, client client.Client, iss api.GenericIssuer, opts CredentialOptions) (aws.Config, error) {
	spec := iss.GetSpec()
	if spec.SecretRef.Name != "" && opts.DisableLegacySecretCredentials {
		return aws.Config{}, ErrSecretCredentialsDisabled
	}
	if spec.SecretRef.Name == "" && spec.ServiceAccountRef == nil && !opts.canUseAmbientCredentials(iss) {
		return aws.Config{}, ErrAmbientDisallowed
	}

	var configOptions []func(*config.LoadOptions) error
	if spec.Region != "" {
		configOptions = append(configOptions, config.WithRegion(spec.Region))
	}
	if spec.SecretRef.Name != "" {
		creds, err := secretCredentials(ctx, client, iss)
		if err != nil {
			return aws.Config{}, err
		}
		configOptions = append(configOptions, config.WithCredentialsProvider(creds))
	}

	cfg, err := config.LoadDefaultConfig(ctx, configOptions...)
	if err != nil {
		return aws.Config{}, err
	}

	switch {
	case spec.ServiceAccountRef != nil:
		token, err := serviceAccountToken(client, iss)
		if err != nil {
			return aws.Config{}, err
		}
		creds := stscreds.NewWebIdentityRoleProvider(sts.NewFromConfig(cfg), spec.Role, token, func(o *stscreds.WebIdentityRoleOptions) {
			o.RoleSessionName = "aws-privateca-issuer"
		})
		cfg.Credentials = aws.NewCredentialsCache(creds)
	case spec.Role != "":
		creds := stscreds.NewAssumeRoleProvider(sts.NewFromConfig(cfg), spec.Role)
		cfg.Credentials = aws.NewCredentialsCache(creds)
	}

	return cfg, nil
}

func secretCredentials(ctx context.Context, client client.Client, iss api.GenericIssuer) (aws.CredentialsProvider, error) {
	ref := iss.GetSpec().SecretRef
	namespace, err := resolveRefNamespace(iss, ref.Namespace)
	if err != nil {
		return nil, fmt.Errorf("secretRef: %w", err)
	}

	secret := new(core.Secret)
	if err := client.Get(ctx, types.NamespacedName{Namespace: namespace, Name: ref.Name}, secret); err != nil {
		return nil, fmt.Errorf("failed to retrieve secret: %v", err)
	}
	accessKey, ok := secret.Data[cmp.Or(ref.AccessKeyIDSelector.Key, "AWS_ACCESS_KEY_ID")]
	if !ok {
		return nil, ErrNoAccessKeyID
	}
	secretKey, ok := secret.Data[cmp.Or(ref.SecretAccessKeySelector.Key, "AWS_SECRET_ACCESS_KEY")]
	if !ok {
		return nil, ErrNoSecretAccessKey
	}
	return credentials.NewStaticCredentialsProvider(string(accessKey), string(secretKey), ""), nil
}

func serviceAccountToken(client client.Client, iss api.GenericIssuer) (stscreds.IdentityTokenRetriever, error) {
	ref := iss.GetSpec().ServiceAccountRef
	namespace, err := resolveRefNamespace(iss, ref.Namespace)
	if err != nil {
		return nil, fmt.Errorf("serviceAccountRef: %w", err)
	}

	return tokenFunc(func() ([]byte, error) {
		sa := &core.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: ref.Name}}
		req := &authv1.TokenRequest{Spec: authv1.TokenRequestSpec{Audiences: []string{"sts.amazonaws.com"}, ExpirationSeconds: ptr.To(int64(600))}}
		if err := client.SubResource("token").Create(context.Background(), sa, req); err != nil {
			return nil, fmt.Errorf("failed to request token for ServiceAccount %s/%s: %w", namespace, ref.Name, err)
		}
		return []byte(req.Status.Token), nil
	}), nil
}

type tokenFunc func() ([]byte, error)

func (f tokenFunc) GetIdentityToken() ([]byte, error) { return f() }

func ClearProvisioners() {
	collection.Clear()
}

// DeleteProvisioner will remove a provisioner if it already exists
func DeleteProvisioner(ctx context.Context, client client.Client, name types.NamespacedName) {
	_, exists := collection.Load(name)
	if exists {
		collection.Delete(name)
	}
}

// GetProvisioner gets a provisioner that has previously been stored or creates a new one
func GetProvisioner(ctx context.Context, client client.Client, iss api.GenericIssuer, opts CredentialOptions) (GenericProvisioner, error) {
	name := types.NamespacedName{Namespace: iss.GetNamespace(), Name: iss.GetName()}
	value, _ := collection.Load(name)
	p, isProvisioner := value.(GenericProvisioner)
	if isProvisioner {
		return p, nil
	}

	config, err := GetConfig(ctx, client, iss, opts)
	if err != nil {
		return nil, err
	}

	spec := iss.GetSpec()
	provisioner := &PCAProvisioner{
		pcaClient: acmpca.NewFromConfig(config, acmpca.WithAPIOptions(
			middleware.AddUserAgentKeyValue(injections.UserAgent, injections.PlugInVersion),
		)),
		arn:             spec.Arn,
		notBeforeOffset: spec.NotBeforeOffset,
	}
	collection.Store(name, provisioner)

	return provisioner, nil
}

// oidNameConstraints is the X.509 Name Constraints extension, RFC 5280 section 4.2.1.10.
var oidNameConstraints = asn1.ObjectIdentifier{2, 5, 29, 30}

// nameConstraintsApiPassthrough looks for a Name Constraints extension in the CSR's
// requested extensions and, if present, returns the ApiPassthrough block that re-presents
// it to PCA. PCA has no dedicated Name Constraints field: unlike SANs or extended key
// usage, it only accepts this extension through the generic CustomExtensions mechanism,
// which requires choosing an _APIPassthrough (or _APICSRPassthrough) template variant --
// see buildTemplateArn and https://docs.aws.amazon.com/privateca/latest/userguide/template-varieties.html.
// Returns nil if the CSR has no Name Constraints extension to carry forward.
func nameConstraintsApiPassthrough(csr *x509.CertificateRequest) *acmpcatypes.ApiPassthrough {
	for _, ext := range csr.Extensions {
		if !ext.Id.Equal(oidNameConstraints) {
			continue
		}
		return &acmpcatypes.ApiPassthrough{
			Extensions: &acmpcatypes.Extensions{
				CustomExtensions: []acmpcatypes.CustomExtension{
					{
						ObjectIdentifier: aws.String(oidNameConstraints.String()),
						Value:            aws.String(base64.StdEncoding.EncodeToString(ext.Value)),
						Critical:         aws.Bool(ext.Critical),
					},
				},
			},
		}
	}
	return nil
}

// idempotencyToken is limited to 64 ASCII characters, so make a fixed length hash.
// @see: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/Run_Instance_Idempotency.html
func idempotencyToken(cr *cmapi.CertificateRequest) string {
	token := []byte(cr.ObjectMeta.Namespace + "/" + cr.ObjectMeta.Name)
	fullHash := fmt.Sprintf("%x", sha256.Sum256(token))
	return fullHash[:36] // Truncate to 36 characters
}

// Sign takes a certificate request and signs it using PCA
func (p *PCAProvisioner) Sign(ctx context.Context, cr *cmapi.CertificateRequest, pcaTemplateName string, log logr.Logger) error {
	block, _ := pem.Decode(cr.Spec.Request)
	if block == nil {
		return fmt.Errorf("failed to decode CSR")
	}

	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return fmt.Errorf("failed to parse CSR: %w", err)
	}
	apiPassthrough := nameConstraintsApiPassthrough(csr)

	issuedAt := p.now()

	validityExpiration := issuedAt.Unix() + DEFAULT_DURATION
	if cr.Spec.Duration != nil {
		validityExpiration = issuedAt.Unix() + int64(cr.Spec.Duration.Seconds())
	}

	// Consider it a "retry" if we try to re-create a cert with the same name in the same namespace
	token := idempotencyToken(cr)

	if err = getSigningAlgorithm(ctx, p); err != nil {
		return err
	}

	pcaTemplateArn := buildTemplateArn(p.arn, cr.Spec, pcaTemplateName, apiPassthrough != nil)

	issueParams := acmpca.IssueCertificateInput{
		CertificateAuthorityArn: aws.String(p.arn),
		SigningAlgorithm:        *p.signingAlgorithm,
		TemplateArn:             aws.String(pcaTemplateArn),
		Csr:                     cr.Spec.Request,
		ApiPassthrough:          apiPassthrough,
		Validity: &acmpcatypes.Validity{
			Type:  acmpcatypes.ValidityPeriodTypeAbsolute,
			Value: &validityExpiration,
		},
		IdempotencyToken:  aws.String(token),
		ValidityNotBefore: notBeforeValidity(issuedAt, p.notBeforeOffset),
	}

	issueOutput, err := p.pcaClient.IssueCertificate(ctx, &issueParams)

	if err != nil {
		return err
	}

	metav1.SetMetaDataAnnotation(&cr.ObjectMeta, "aws-privateca-issuer/certificate-arn", *issueOutput.CertificateArn)

	log.Info("Issued certificate with arn: " + *issueOutput.CertificateArn)

	return nil
}

func (p *PCAProvisioner) Get(ctx context.Context, cr *cmapi.CertificateRequest, certArn string, log logr.Logger) ([]byte, []byte, error) {
	getParams := acmpca.GetCertificateInput{
		CertificateArn:          aws.String(certArn),
		CertificateAuthorityArn: aws.String(p.arn),
	}

	getOutput, err := p.pcaClient.GetCertificate(ctx, &getParams)
	if err != nil {
		return nil, nil, err
	}

	certPem := []byte(*getOutput.Certificate + "\n")
	chainPem := []byte(*getOutput.CertificateChain)
	chainIntCAs, rootCA, err := splitRootCACertificate(chainPem)
	if err != nil {
		return nil, nil, err
	}
	certPem = append(certPem, chainIntCAs...)

	log.Info("Created certificate with arn: " + certArn)

	return certPem, rootCA, nil
}

func getSigningAlgorithm(ctx context.Context, p *PCAProvisioner) error {
	if p.signingAlgorithm != nil {
		return nil
	}

	describeParams := acmpca.DescribeCertificateAuthorityInput{
		CertificateAuthorityArn: aws.String(p.arn),
	}
	describeOutput, err := p.pcaClient.DescribeCertificateAuthority(ctx, &describeParams)

	if err != nil {
		return err
	}

	p.signingAlgorithm = &describeOutput.CertificateAuthority.CertificateAuthorityConfiguration.SigningAlgorithm
	return nil
}

func (p *PCAProvisioner) now() time.Time {
	if p.clock != nil {
		return p.clock()
	}

	return time.Now()
}

func notBeforeValidity(issuedAt time.Time, offset *metav1.Duration) *acmpcatypes.Validity {
	backdate := DEFAULT_NOT_BEFORE_OFFSET
	if offset != nil {
		backdate = offset.Duration
	}

	notBefore := issuedAt.Add(-backdate).Unix()
	return &acmpcatypes.Validity{
		Type:  acmpcatypes.ValidityPeriodTypeAbsolute,
		Value: &notBefore,
	}
}

// buildTemplateArn picks a PCA template. An explicit templateName (configured on the
// Issuer) is always honored as-is: we don't second-guess an operator's own template
// choice. Otherwise, a template is auto-selected from the CertificateRequest's usages,
// and if needsApiPassthrough is set, upgraded to its _APIPassthrough variant -- PCA's
// base templates ("CodeSigningCertificate/V1" etc.) reject the ApiPassthrough parameter
// outright, only the _APIPassthrough / _APICSRPassthrough variant of each template
// accepts it. See https://docs.aws.amazon.com/privateca/latest/userguide/template-varieties.html
func buildTemplateArn(caArn string, spec cmapi.CertificateRequestSpec, templateName string, needsApiPassthrough bool) string {
	parsedArn, _ := arn.Parse(caArn)
	prefix := "arn:" + parsedArn.Partition + ":acm-pca:::template/"

	if templateName != "" {
		return prefix + templateName
	}

	selected := autoSelectTemplateName(spec)
	if needsApiPassthrough && !strings.Contains(selected, "Passthrough") {
		selected = strings.Replace(selected, "/V1", "_APIPassthrough/V1", 1)
	}
	return prefix + selected
}

func autoSelectTemplateName(spec cmapi.CertificateRequestSpec) string {
	if spec.IsCA {
		return "SubordinateCACertificate_PathLen0/V1"
	}

	if len(spec.Usages) == 1 {
		switch spec.Usages[0] {
		case cmapi.UsageCodeSigning:
			return "CodeSigningCertificate/V1"
		case cmapi.UsageClientAuth:
			return "EndEntityClientAuthCertificate/V1"
		case cmapi.UsageServerAuth:
			return "EndEntityServerAuthCertificate/V1"
		case cmapi.UsageOCSPSigning:
			return "OCSPSigningCertificate/V1"
		}
	} else if len(spec.Usages) == 2 {
		clientServer := (spec.Usages[0] == cmapi.UsageClientAuth && spec.Usages[1] == cmapi.UsageServerAuth)
		serverClient := (spec.Usages[0] == cmapi.UsageServerAuth && spec.Usages[1] == cmapi.UsageClientAuth)
		if clientServer || serverClient {
			return "EndEntityCertificate/V1"
		}
	}

	// Already an _APICSRPassthrough variant, so needsApiPassthrough never needs to
	// touch this fallback.
	return "BlankEndEntityCertificate_APICSRPassthrough/V1"
}

func splitRootCACertificate(caCertChainPem []byte) ([]byte, []byte, error) {
	var caChainCerts []byte
	var rootCACert []byte
	for {
		block, rest := pem.Decode(caCertChainPem)
		if block == nil || block.Type != "CERTIFICATE" {
			return nil, nil, fmt.Errorf("failed to read certificate")
		}
		var encBuf bytes.Buffer
		if err := pem.Encode(&encBuf, block); err != nil {
			return nil, nil, err
		}
		if len(rest) > 0 {
			caChainCerts = append(caChainCerts, encBuf.Bytes()...)
			caCertChainPem = rest
		} else {
			rootCACert = append(rootCACert, encBuf.Bytes()...)
			break
		}
	}
	return caChainCerts, rootCACert, nil
}
