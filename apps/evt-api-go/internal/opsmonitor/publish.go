package opsmonitor

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatch"
	ct "github.com/aws/aws-sdk-go-v2/service/cloudwatch/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

var ErrPublish = errors.New("OPS_METRIC_DELIVERY_UNCONFIRMED")

type Packet struct {
	Namespace  string  `json:"Namespace"`
	MetricData []Datum `json:"MetricData"`
}
type Datum struct {
	MetricName        string      `json:"MetricName"`
	Dimensions        []Dimension `json:"Dimensions"`
	Timestamp         string      `json:"Timestamp"`
	Value             int         `json:"Value"`
	Unit              string      `json:"Unit"`
	StorageResolution int32       `json:"StorageResolution"`
}
type Dimension struct {
	Name  string `json:"Name"`
	Value string `json:"Value"`
}
type identityAPI interface {
	GetCallerIdentity(context.Context, *sts.GetCallerIdentityInput, ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error)
}
type metricAPI interface {
	PutMetricData(context.Context, *cloudwatch.PutMetricDataInput, ...func(*cloudwatch.Options)) (*cloudwatch.PutMetricDataOutput, error)
}

var writerARN = regexp.MustCompile(`^arn:aws:iam::[0-9]{12}:user/norstar-ops-(recovery|host)-writer$`)

func publish(ctx context.Context, identity identityAPI, metrics metricAPI, expected string, packet Packet, now time.Time) error {
	m := writerARN.FindStringSubmatch(expected)
	if m == nil || identity == nil || metrics == nil {
		return ErrPublish
	}
	allowed := map[string]bool{"Recovery": true}
	namespace := "NorStar/CveraRecovery"
	if m[1] == "host" {
		namespace = "NorStar/CveraHost"
		allowed = map[string]bool{"MemoryReserve": true, "DiskReserve": true}
	}
	if packet.Namespace != namespace || len(packet.MetricData) != len(allowed) {
		return ErrPublish
	}
	data := make([]ct.MetricDatum, 0, len(allowed))
	seen := map[string]bool{}
	for _, d := range packet.MetricData {
		stamp, e := time.Parse(time.RFC3339Nano, d.Timestamp)
		if e != nil || stamp.After(now.Add(30*time.Second)) || now.Sub(stamp) > 300*time.Second || d.MetricName != "SignalState" || d.Unit != "None" || d.StorageResolution != 60 || d.Value < int(Healthy) || d.Value > int(Unmonitored) || len(d.Dimensions) != 1 || d.Dimensions[0].Name != "Signal" {
			return ErrPublish
		}
		signal := d.Dimensions[0].Value
		if !allowed[signal] || seen[signal] {
			return ErrPublish
		}
		seen[signal] = true
		data = append(data, ct.MetricDatum{MetricName: aws.String(d.MetricName), Dimensions: []ct.Dimension{{Name: aws.String("Signal"), Value: aws.String(signal)}}, Timestamp: &stamp, Value: aws.Float64(float64(d.Value)), Unit: ct.StandardUnitNone, StorageResolution: aws.Int32(60)})
	}
	actual, e := identity.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if e != nil || actual == nil || aws.ToString(actual.Arn) != expected {
		return ErrPublish
	}
	// One exact submission; SDK automatic retries are disabled by Publish.
	if _, e = metrics.PutMetricData(ctx, &cloudwatch.PutMetricDataInput{Namespace: aws.String(namespace), MetricData: data}); e != nil {
		return ErrPublish
	}
	return nil
}

// Publish uses only the explicitly installed source-specific SDK profile. It
// rejects ambient credentials, verifies the exact non-root machine principal,
// pins AWS endpoints/region and never returns source/provider error text.
func Publish(ctx context.Context, profile, expected string, packet Packet) error {
	m := writerARN.FindStringSubmatch(expected)
	if m == nil || profile != "norstar-ops-"+m[1] {
		return ErrPublish
	}
	for _, key := range []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_CA_BUNDLE", "AWS_ENDPOINT_URL", "AWS_ENDPOINT_URL_STS", "AWS_ENDPOINT_URL_CLOUDWATCH"} {
		if os.Getenv(key) != "" {
			return ErrPublish
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	c, e := config.LoadDefaultConfig(ctx, config.WithRegion("us-west-1"), config.WithSharedConfigProfile(profile), config.WithRetryMaxAttempts(1), config.WithHTTPClient(&http.Client{Timeout: 4 * time.Second}))
	if e != nil {
		return ErrPublish
	}
	c.ClientLogMode = 0
	id := sts.NewFromConfig(c, func(o *sts.Options) {
		o.BaseEndpoint = aws.String("https://sts.us-west-1.amazonaws.com")
		o.EndpointResolverV2 = sts.NewDefaultEndpointResolverV2()
	})
	cw := cloudwatch.NewFromConfig(c, func(o *cloudwatch.Options) {
		o.BaseEndpoint = aws.String("https://monitoring.us-west-1.amazonaws.com")
		o.EndpointResolverV2 = cloudwatch.NewDefaultEndpointResolverV2()
	})
	return publish(ctx, id, cw, expected, packet, time.Now())
}

func (p Packet) AcceptedSummary() string {
	return fmt.Sprintf("OPS_METRICS_ACCEPTED namespace=%s series=%d", p.Namespace, len(p.MetricData))
}
