package storage

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	pub "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/portablepublication"
	pt "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/portabletrust"
)

// PublicationObjects uses the established Spaces client, never credential-
// directed retrieval. It exposes only bounded origin reads and conditional
// public writes; caller configuration must constrain the approved namespace.
// Actual provider conditional-write support requires an operational probe before
// activation. Unsupported responses fail closed rather than using ordinary PUT.
type PublicationObjects struct {
	Store  *S3Store
	Prefix string
}

func (p PublicationObjects) allowed(key string) bool {
	return p.Store != nil && p.Store.client != nil && p.Prefix != "" && len(key) > len(p.Prefix)+1 && key[:len(p.Prefix)+1] == p.Prefix+"/"
}
func (p PublicationObjects) Get(ctx context.Context, key string) (pub.Object, error) {
	if !p.allowed(key) {
		return pub.Object{}, pub.ErrDistribution
	}
	out, err := p.Store.client.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(p.Store.bucket), Key: aws.String(key)})
	if err != nil {
		var absent *s3types.NoSuchKey
		if errors.As(err, &absent) {
			return pub.Object{}, pub.ErrAbsent
		}
		return pub.Object{}, pub.ErrDistribution
	}
	defer out.Body.Close()
	if out.ContentLength != nil && *out.ContentLength > pt.MaxBytes {
		return pub.Object{}, pub.ErrDistribution
	}
	body, err := io.ReadAll(io.LimitReader(out.Body, pt.MaxBytes+1))
	if err != nil || len(body) > pt.MaxBytes || out.ETag == nil || *out.ETag == "" {
		return pub.Object{}, pub.ErrDistribution
	}
	return pub.Object{Body: body, Revision: *out.ETag}, nil
}
func (p PublicationObjects) Put(ctx context.Context, key string, body []byte, mime, revision string) error {
	if !p.allowed(key) || len(body) == 0 || len(body) > pt.MaxBytes || (mime != "application/jwt" && mime != "application/json") {
		return pub.ErrDistribution
	}
	in := &s3.PutObjectInput{Bucket: aws.String(p.Store.bucket), Key: aws.String(key), Body: bytes.NewReader(body), ContentType: aws.String(mime), ACL: s3types.ObjectCannedACLPublicRead}
	if revision == "" {
		in.IfNoneMatch = aws.String("*")
	} else {
		in.IfMatch = aws.String(revision)
	}
	// Mutable discovery objects must revalidate; only immutable JWT paths receive
	// cacheable responses. Raw JWT aliases are a separate activation concern.
	if !strings.HasPrefix(key, p.Prefix+"/versions/") {
		in.CacheControl = aws.String("no-cache, max-age=0, must-revalidate")
	} else {
		in.CacheControl = aws.String("public, max-age=31536000, immutable")
	}
	if _, err := p.Store.client.PutObject(ctx, in); err != nil {
		return pub.ErrDistribution
	}
	return nil
}
