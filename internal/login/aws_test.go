package login

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/moexx399/vaultctx/internal/store"
)

// setStaticAWSCreds points the default AWS credential chain at static
// environment credentials and keeps it away from real config and IMDS.
func setStaticAWSCreds(t *testing.T) {
	t.Helper()
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIDEXAMPLE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY")
	t.Setenv("AWS_SESSION_TOKEN", "")
	isolateAWSConfig(t)
}

// isolateAWSConfig keeps the AWS SDK away from the real ~/.aws, web
// identity, container credentials and IMDS.
func isolateAWSConfig(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(dir, "credentials"))
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(dir, "config"))
	for _, k := range []string{"AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_REGION", "AWS_DEFAULT_REGION",
		"AWS_ROLE_ARN", "AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
		"AWS_CONTAINER_CREDENTIALS_FULL_URI", "AWS_SDK_LOAD_CONFIG"} {
		t.Setenv(k, "")
	}
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
}

func b64(t *testing.T, v any) string {
	t.Helper()
	s, _ := v.(string)
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("decode %q: %v", s, err)
	}
	return string(b)
}

func TestAWSLogin(t *testing.T) {
	setStaticAWSCreds(t)
	var got map[string]any
	client := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/auth/aws-prod/login" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		json.NewDecoder(r.Body).Decode(&got)
		writeAuth(w, "tok-aws")
	}))
	secret, err := Login(context.Background(), client, store.Auth{
		Method: "aws", Mount: "aws-prod/", Role: "app", Region: "eu-west-1",
		Params: map[string]string{"header_value": "vault.example.com"},
	}, UI{Err: io.Discard})
	if err != nil {
		t.Fatal(err)
	}
	if id, _ := secret.TokenID(); id != "tok-aws" {
		t.Errorf("token = %q", id)
	}
	if got["role"] != "app" || got["iam_http_request_method"] != "POST" {
		t.Errorf("login body = %v", got)
	}

	reqURL, err := url.Parse(b64(t, got["iam_request_url"]))
	if err != nil {
		t.Fatal(err)
	}
	// awsutil always targets the global STS endpoint; the region only sets
	// the SigV4 signing scope (checked below).
	if reqURL.Host != "sts.amazonaws.com" {
		t.Errorf("iam_request_url = %s", reqURL)
	}
	if body := b64(t, got["iam_request_body"]); !strings.Contains(body, "Action=GetCallerIdentity") {
		t.Errorf("iam_request_body = %q", body)
	}
	var headers map[string][]string
	if err := json.Unmarshal([]byte(b64(t, got["iam_request_headers"])), &headers); err != nil {
		t.Fatal(err)
	}
	authz := strings.Join(headers["Authorization"], "")
	if !strings.Contains(authz, "Credential=AKIDEXAMPLE/") || !strings.Contains(authz, "/eu-west-1/sts/aws4_request") {
		t.Errorf("Authorization = %q", authz)
	}
	if hv := strings.Join(headers["X-Vault-Aws-Iam-Server-Id"], ""); hv != "vault.example.com" {
		t.Errorf("signed X-Vault-AWS-IAM-Server-ID = %q (headers %v)", hv, headers)
	}
}

func TestAWSLoginDefaults(t *testing.T) {
	setStaticAWSCreds(t)
	var got map[string]any
	client := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/auth/aws/login" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		json.NewDecoder(r.Body).Decode(&got)
		writeAuth(w, "tok-aws")
	}))
	if _, err := Login(context.Background(), client, store.Auth{Method: "aws"}, UI{Err: io.Discard}); err != nil {
		t.Fatal(err)
	}
	if _, ok := got["role"]; ok {
		t.Errorf("role sent without being configured: %v", got)
	}
	var headers map[string][]string
	if err := json.Unmarshal([]byte(b64(t, got["iam_request_headers"])), &headers); err != nil {
		t.Fatal(err)
	}
	if authz := strings.Join(headers["Authorization"], ""); !strings.Contains(authz, "/us-east-1/sts/aws4_request") {
		t.Errorf("Authorization = %q", authz)
	}
	if _, ok := headers["X-Vault-Aws-Iam-Server-Id"]; ok {
		t.Errorf("server ID header set without header_value: %v", headers)
	}
}
func TestAWSLoginUsesSharedConfigProfile(t *testing.T) {
	isolateAWSConfig(t)
	t.Setenv("AWS_ACCESS_KEY_ID", "")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "")
	t.Setenv("AWS_SESSION_TOKEN", "")
	t.Setenv("AWS_PROFILE", "dev")
	creds := "[dev]\naws_access_key_id = AKIDPROFILE\naws_secret_access_key = secret\n"
	if err := os.WriteFile(os.Getenv("AWS_SHARED_CREDENTIALS_FILE"), []byte(creds), 0o600); err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	client := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewDecoder(r.Body).Decode(&got)
		writeAuth(w, "tok-aws")
	}))
	if _, err := Login(context.Background(), client, store.Auth{Method: "aws"}, UI{Err: io.Discard}); err != nil {
		t.Fatal(err)
	}
	var headers map[string][]string
	if err := json.Unmarshal([]byte(b64(t, got["iam_request_headers"])), &headers); err != nil {
		t.Fatal(err)
	}
	if authz := strings.Join(headers["Authorization"], ""); !strings.Contains(authz, "Credential=AKIDPROFILE/") {
		t.Errorf("Authorization = %q", authz)
	}
}

func TestAWSLoginNoCredentials(t *testing.T) {
	isolateAWSConfig(t)
	t.Setenv("AWS_ACCESS_KEY_ID", "")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "")
	client := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("login request sent without AWS credentials")
	}))
	_, err := Login(context.Background(), client, store.Auth{Method: "aws"}, UI{Err: io.Discard})
	if err == nil || !strings.Contains(err.Error(), "AWS credentials") {
		t.Errorf("err = %v", err)
	}
}
