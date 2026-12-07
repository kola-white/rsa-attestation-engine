package storage

import (
	"bytes"
	"context"
	"errors"
	"io"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
	"github.com/google/uuid"
)

// ProbePublicationConditions touches one random, private diagnostic object in
// the existing bucket, outside every trust namespace. It never uploads a JWT,
// credential or private record. Its exact key is deleted and absence checked
// before returning; callers must retain CleanupConfirmed even on failure.
type PublicationProbe struct {
	CreateDenied, StaleUpdateDenied, UpdateAccepted, CleanupConfirmed bool
	ObjectKey                                                         string
}

func (s *S3Store) ProbePublicationConditions(ctx context.Context) (result PublicationProbe) {
	if s == nil || s.client == nil {
		return result
	}
	key := "cvera-diagnostics/stage4f-conditional-" + uuid.NewString()
	result.ObjectKey = key
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if _, err := s.client.DeleteObject(cleanup, &s3.DeleteObjectInput{Bucket: aws.String(s.bucket), Key: aws.String(key)}); err != nil {
			return
		}
		out, err := s.client.GetObject(cleanup, &s3.GetObjectInput{Bucket: aws.String(s.bucket), Key: aws.String(key)})
		if out != nil && out.Body != nil {
			out.Body.Close()
		}
		var missing *s3types.NoSuchKey
		result.CleanupConfirmed = errors.As(err, &missing)
	}()
	put := func(body, match, none string) (*s3.PutObjectOutput, error) {
		in := &s3.PutObjectInput{Bucket: aws.String(s.bucket), Key: aws.String(key), Body: bytes.NewReader([]byte(body)), ACL: s3types.ObjectCannedACLPrivate, ContentType: aws.String("text/plain"), CacheControl: aws.String("no-store")}
		if match != "" {
			in.IfMatch = aws.String(match)
		}
		if none != "" {
			in.IfNoneMatch = aws.String(none)
		}
		return s.client.PutObject(ctx, in)
	}
	precondition := func(err error) bool {
		var e smithy.APIError
		return errors.As(err, &e) && e.ErrorCode() == "PreconditionFailed"
	}
	first, err := put("probe-a", "", "*")
	if err != nil || first.ETag == nil {
		return result
	}
	_, err = put("probe-b", "", "*")
	result.CreateDenied = precondition(err)
	if !result.CreateDenied {
		return result
	}
	_, err = put("probe-c", `"00000000000000000000000000000000"`, "")
	result.StaleUpdateDenied = precondition(err)
	if !result.StaleUpdateDenied {
		return result
	}
	_, err = put("probe-d", *first.ETag, "")
	if err != nil {
		return result
	}
	out, err := s.client.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(s.bucket), Key: aws.String(key)})
	if err != nil {
		return result
	}
	defer out.Body.Close()
	body, err := io.ReadAll(io.LimitReader(out.Body, 32))
	result.UpdateAccepted = err == nil && string(body) == "probe-d"
	return result
}
