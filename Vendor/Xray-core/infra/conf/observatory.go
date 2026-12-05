package conf

import (
	"net/http"
	"net/url"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/xtls/xray-core/app/observatory"
	"github.com/xtls/xray-core/app/observatory/burst"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/infra/conf/cfgcommon/duration"
)

const (
	minObservatoryInterval = 10 * time.Second
	maxObservatoryInterval = 24 * time.Hour
)

func validateObservatoryURL(raw string, method string) error {
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("invalid observatory URL").Base(err)
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme != "http" && scheme != "https") || u.Host == "" {
		return errors.New("observatory URL must use http or https with a host")
	}
	if method == "" {
		method = http.MethodGet
	}
	if _, err := http.NewRequest(method, raw, nil); err != nil {
		return errors.New("invalid observatory request URL").Base(err)
	}
	return nil
}

type ObservatoryConfig struct {
	SubjectSelector   []string          `json:"subjectSelector"`
	ProbeURL          string            `json:"probeURL"`
	ProbeInterval     duration.Duration `json:"probeInterval"`
	EnableConcurrency bool              `json:"enableConcurrency"`
}

func (o *ObservatoryConfig) Build() (proto.Message, error) {
	if err := validateObservatoryURL(o.ProbeURL, http.MethodGet); err != nil {
		return nil, err
	}
	if o.ProbeInterval < 0 {
		return nil, errors.New("observatory probeInterval must not be negative")
	}
	if o.ProbeInterval != 0 && (time.Duration(o.ProbeInterval) < minObservatoryInterval || time.Duration(o.ProbeInterval) > maxObservatoryInterval) {
		return nil, errors.New("observatory probeInterval must be between 10s and 24h")
	}
	return &observatory.Config{SubjectSelector: o.SubjectSelector, ProbeUrl: o.ProbeURL, ProbeInterval: int64(o.ProbeInterval), EnableConcurrency: o.EnableConcurrency}, nil
}

type BurstObservatoryConfig struct {
	SubjectSelector []string `json:"subjectSelector"`
	// health check settings
	HealthCheck *HealthCheckSettings `json:"pingConfig,omitempty"`
}

func (b BurstObservatoryConfig) Build() (proto.Message, error) {
	if b.HealthCheck == nil {
		return nil, errors.New("BurstObservatory requires a valid pingConfig")
	}
	if result, err := b.HealthCheck.Build(); err == nil {
		return &burst.Config{SubjectSelector: b.SubjectSelector, PingConfig: result.(*burst.HealthPingConfig)}, nil
	} else {
		return nil, err
	}
}
