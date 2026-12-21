package opsmonitor

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatch"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

type fakeIdentity struct {
	arn   string
	calls int
}

func (f *fakeIdentity) GetCallerIdentity(context.Context, *sts.GetCallerIdentityInput, ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error) {
	f.calls++
	return &sts.GetCallerIdentityOutput{Arn: aws.String(f.arn)}, nil
}

type fakeMetrics struct {
	calls int
	err   error
	last  *cloudwatch.PutMetricDataInput
}

func (f *fakeMetrics) PutMetricData(_ context.Context, v *cloudwatch.PutMetricDataInput, _ ...func(*cloudwatch.Options)) (*cloudwatch.PutMetricDataOutput, error) {
	f.calls++
	f.last = v
	return &cloudwatch.PutMetricDataOutput{}, f.err
}
func recoveryPacket(now time.Time) Packet {
	return Packet{Namespace: "NorStar/CveraRecovery", MetricData: []Datum{{MetricName: "SignalState", Dimensions: []Dimension{{"Signal", "Recovery"}}, Timestamp: now.Format(time.RFC3339Nano), Value: 3, Unit: "None", StorageResolution: 60}}}
}

func TestPublishAuthenticatesExactWriterAndSendsUnavailable(t *testing.T) {
	now := time.Now().UTC()
	arn := "arn:aws:iam::123456789012:user/norstar-ops-recovery-writer"
	id := &fakeIdentity{arn: arn}
	cw := &fakeMetrics{}
	if e := publish(context.Background(), id, cw, arn, recoveryPacket(now), now); e != nil || id.calls != 1 || cw.calls != 1 || *cw.last.MetricData[0].Value != 3 {
		t.Fatalf("%v %d %d", e, id.calls, cw.calls)
	}
	cw.err = errors.New("sensitive provider text must never escape")
	if e := publish(context.Background(), id, cw, arn, recoveryPacket(now), now); e != ErrPublish || cw.calls != 2 {
		t.Fatal("ambiguous submission retried or exposed", e, cw.calls)
	}
}
func TestWrongWriterAndNamespaceCannotPublish(t *testing.T) {
	now := time.Now().UTC()
	arn := "arn:aws:iam::123456789012:user/norstar-ops-recovery-writer"
	for _, bad := range []string{"arn:aws:iam::123456789012:root", "arn:aws:iam::123456789012:user/admin", "arn:aws:iam::222222222222:user/norstar-ops-recovery-writer"} {
		id := &fakeIdentity{arn: bad}
		cw := &fakeMetrics{}
		if publish(context.Background(), id, cw, arn, recoveryPacket(now), now) != ErrPublish || cw.calls != 0 {
			t.Fatal("wrong actor published")
		}
	}
	for _, kind := range []string{"namespace", "signal", "stale", "future", "cardinality", "state", "duplicate"} {
		p := recoveryPacket(now)
		switch kind {
		case "namespace":
			p.Namespace = "NorStar/CveraOps"
		case "signal":
			p.MetricData[0].Dimensions[0].Value = "API"
		case "stale":
			p.MetricData[0].Timestamp = now.Add(-301 * time.Second).Format(time.RFC3339Nano)
		case "future":
			p.MetricData[0].Timestamp = now.Add(time.Minute).Format(time.RFC3339Nano)
		case "cardinality":
			p.MetricData[0].Dimensions = append(p.MetricData[0].Dimensions, Dimension{"customer", "private"})
		case "state":
			p.MetricData[0].Value = 9
		case "duplicate":
			p.MetricData = append(p.MetricData, p.MetricData[0])
		}
		id := &fakeIdentity{arn: arn}
		cw := &fakeMetrics{}
		if publish(context.Background(), id, cw, arn, p, now) != ErrPublish || cw.calls != 0 || id.calls != 0 {
			t.Fatal("invalid metadata reached AWS", kind)
		}
	}
}
func TestAmbientCredentialAndWrongProfileRejectionBeforeNetwork(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "synthetic-not-an-actual-secret")
	if Publish(context.Background(), "norstar-ops-recovery", "arn:aws:iam::123456789012:user/norstar-ops-recovery-writer", recoveryPacket(time.Now())) != ErrPublish {
		t.Fatal("ambient credential accepted")
	}
	if Publish(context.Background(), "default", "arn:aws:iam::123456789012:user/norstar-ops-recovery-writer", recoveryPacket(time.Now())) != ErrPublish {
		t.Fatal("wrong profile accepted")
	}
}
