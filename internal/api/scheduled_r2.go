package api

import (
	"context"
	"errors"
	"net/http"
	"os"
	"regexp"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

// There is no user-supplied URL. Use only R2's S3 endpoint, explicit static
// credentials, and a client which cannot redirect a signed request.
type backupR2 struct {
	Account, Zone, Bucket, AccessKey, SecretKey string
}

var (
	backupAccount    = regexp.MustCompile(`^[a-f0-9]{32}$`)
	backupBucket     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$`)
	backupCredential = regexp.MustCompile(`^[a-zA-Z0-9_+/=-]{16,256}$`)
)

func (b backupR2) valid() bool {
	switch b.Zone {
	case "", "us", "eu", "fedramp":
	default:
		return false
	}
	return backupAccount.MatchString(b.Account) && backupBucket.MatchString(b.Bucket) &&
		backupCredential.MatchString(b.AccessKey) && backupCredential.MatchString(b.SecretKey)
}

func (b backupR2) sameTarget(other backupR2) bool {
	return b.Account == other.Account && b.Zone == other.Zone && b.Bucket == other.Bucket
}

func (b backupR2) client(transport http.RoundTripper) *s3.Client {
	endpoint := b.Account
	if b.Zone != "" {
		endpoint += "." + b.Zone
	}
	return s3.New(s3.Options{
		BaseEndpoint: aws.String("https://" + endpoint + ".r2.cloudflarestorage.com"),
		Region:       "auto", UsePathStyle: true,
		RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired,
		ResponseChecksumValidation: aws.ResponseChecksumValidationWhenRequired,
		Credentials:                credentials.NewStaticCredentialsProvider(b.AccessKey, b.SecretKey, ""),
		HTTPClient: &http.Client{
			Timeout: 8 * time.Minute, Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	})
}

// Read back the entire encrypted object. An upload acknowledgment, object
// length or ETag alone does not prove that these bytes can be retrieved.
func (b backupR2) mirror(ctx context.Context, client *s3.Client, f *os.File, r backupRecord) error {
	key := "mmpanel/" + r.Name
	_, err := client.PutObject(ctx, &s3.PutObjectInput{
		Bucket: &b.Bucket, Key: &key, Body: f, ContentLength: &r.Size,
		ContentType: aws.String("application/octet-stream"),
	})
	if err != nil {
		return errors.New("R2 上传失败，请检查账户、存储桶、密钥权限和网络")
	}
	got, err := client.GetObject(ctx, &s3.GetObjectInput{Bucket: &b.Bucket, Key: &key})
	if err != nil {
		return errors.New("R2 回读失败，请检查读取权限和网络")
	}
	defer got.Body.Close()
	if !r.verify(got.Body) {
		return errors.New("R2 文件大小或 SHA-256 校验失败，已保留此前的远端备份")
	}
	return nil
}

func (b backupR2) remove(ctx context.Context, client *s3.Client, name string) error {
	_, err := client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &b.Bucket, Key: aws.String("mmpanel/" + name)})
	return err
}
