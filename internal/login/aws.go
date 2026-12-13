package login

import (
	"context"
	"fmt"

	"github.com/aws/aws-sdk-go/aws/session"
	"github.com/hashicorp/go-hclog"
	"github.com/hashicorp/go-secure-stdlib/awsutil"
	"github.com/hashicorp/vault/api"
)

// awsLogin logs in with the aws auth method's iam type: it signs an
// sts:GetCallerIdentity request with credentials from the default AWS chain
// and sends it to Vault, which forwards it to STS to identify the caller.
//
// The chain is the AWS SDK's: environment variables, AWS_PROFILE and the
// shared config/credentials files (including SSO and credential_process),
// web identity, then ECS/EC2 instance credentials. (api/auth/aws is not used
// because it only reads the shared credentials file when
// AWS_SHARED_CREDENTIALS_FILE is set and ignores ~/.aws/config.) region is
// the SigV4 signing region (empty means us-east-1, like
// `vault login -method=aws`) and must match the STS region the Vault server
// uses.
func awsLogin(ctx context.Context, client *api.Client, mount, role, region string, data map[string]any) (*api.Secret, error) {
	sess, err := session.NewSessionWithOptions(session.Options{SharedConfigState: session.SharedConfigEnable})
	if err != nil {
		return nil, fmt.Errorf("load AWS config: %w", err)
	}
	creds := sess.Config.Credentials
	if _, err := creds.GetWithContext(ctx); err != nil {
		return nil, fmt.Errorf("get AWS credentials: %w", err)
	}
	if region == "" {
		region = awsutil.DefaultRegion
	}
	loginData, err := awsutil.GenerateLoginData(creds, awsHeaderValue(data), region, hclog.NewNullLogger())
	if err != nil {
		return nil, fmt.Errorf("sign AWS login request: %w", err)
	}
	if role != "" {
		loginData["role"] = role
	}
	return client.Logical().WriteWithContext(ctx, "auth/"+mount+"/login", loginData)
}

// awsHeaderValue returns the X-Vault-AWS-IAM-Server-ID header value from the
// header_value param (or its Vault name, iam_server_id_header_value).
func awsHeaderValue(data map[string]any) string {
	for _, k := range []string{"header_value", "iam_server_id_header_value"} {
		if v, _ := data[k].(string); v != "" {
			return v
		}
	}
	return ""
}
