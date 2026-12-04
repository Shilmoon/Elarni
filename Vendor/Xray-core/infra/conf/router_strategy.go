package conf

import (
	"math"
	"net/http"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/xtls/xray-core/app/observatory/burst"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/infra/conf/cfgcommon/duration"
)

const (
	strategyRandom     string = "random"
	strategyLeastPing  string = "leastping"
	strategyRoundRobin string = "roundrobin"
	strategyLeastLoad  string = "leastload"
)

var strategyConfigLoader = NewJSONConfigLoader(ConfigCreatorCache{
	strategyRandom:     func() interface{} { return new(strategyEmptyConfig) },
	strategyLeastPing:  func() interface{} { return new(strategyEmptyConfig) },
	strategyRoundRobin: func() interface{} { return new(strategyEmptyConfig) },
	strategyLeastLoad:  func() interface{} { return new(strategyLeastLoadConfig) },
}, "type", "settings")

type strategyEmptyConfig struct{}

func (v *strategyEmptyConfig) Build() (proto.Message, error) {
	return nil, nil
}

type strategyLeastLoadConfig struct {
	// weight settings
	Costs []*router.StrategyWeight `json:"costs,omitempty"`
	// ping rtt baselines
	Baselines []duration.Duration `json:"baselines,omitempty"`
	// expected nodes count to select
	Expected int32 `json:"expected,omitempty"`
	// max acceptable rtt, filter away high delay nodes. default 0
	MaxRTT duration.Duration `json:"maxRTT,omitempty"`
	// acceptable failure rate
	Tolerance float64 `json:"tolerance,omitempty"`
}

// HealthCheckSettings holds settings for health Checker
type HealthCheckSettings struct {
	Destination   string            `json:"destination"`
	Connectivity  string            `json:"connectivity"`
	Interval      duration.Duration `json:"interval"`
	SamplingCount int               `json:"sampling"`
	Timeout       duration.Duration `json:"timeout"`
	HttpMethod    string            `json:"httpMethod"`
}

const (
	maxHealthPingSamplingCount = 256
	maxHealthPingTimeout       = 5 * time.Minute
)

func (h HealthCheckSettings) Build() (proto.Message, error) {
	var httpMethod string
	if h.HttpMethod == "" {
		httpMethod = http.MethodHead
	} else {
		httpMethod = strings.TrimSpace(h.HttpMethod)
	}
	if httpMethod != http.MethodHead && httpMethod != http.MethodGet {
		return nil, errors.New("burstObservatory httpMethod must be HEAD or GET")
	}
	destination := strings.TrimSpace(h.Destination)
	if err := validateObservatoryURL(destination, httpMethod); err != nil {
		return nil, err
	}
	connectivity := strings.TrimSpace(h.Connectivity)
	if err := validateObservatoryURL(connectivity, httpMethod); err != nil {
		return nil, err
	}
	if h.SamplingCount < 0 || h.SamplingCount > maxHealthPingSamplingCount {
		return nil, errors.New("burstObservatory sampling must be between 0 and 256")
	}
	if h.Interval < 0 {
		return nil, errors.New("burstObservatory interval must not be negative")
	}
	if h.Interval != 0 && (time.Duration(h.Interval) < minObservatoryInterval || time.Duration(h.Interval) > maxObservatoryInterval) {
		return nil, errors.New("burstObservatory interval must be between 10s and 24h")
	}
	if h.Timeout < 0 || time.Duration(h.Timeout) > maxHealthPingTimeout {
		return nil, errors.New("burstObservatory timeout out of range")
	}
	effectiveInterval := time.Duration(h.Interval)
	if effectiveInterval == 0 {
		effectiveInterval = time.Minute
	}
	effectiveSampling := h.SamplingCount
	if effectiveSampling == 0 {
		effectiveSampling = 10
	}
	if int64(effectiveInterval) > math.MaxInt64/2/int64(effectiveSampling) {
		return nil, errors.New("burstObservatory interval * sampling overflows duration")
	}
	return &burst.HealthPingConfig{
		Destination:   destination,
		Connectivity:  connectivity,
		Interval:      int64(h.Interval),
		Timeout:       int64(h.Timeout),
		SamplingCount: int32(h.SamplingCount),
		HttpMethod:    httpMethod,
	}, nil
}

// Build implements Buildable.
func (v *strategyLeastLoadConfig) Build() (proto.Message, error) {
	config := &router.StrategyLeastLoadConfig{}
	config.Costs = v.Costs
	config.Tolerance = float32(v.Tolerance)
	if config.Tolerance < 0 {
		config.Tolerance = 0
	}
	if config.Tolerance > 1 {
		config.Tolerance = 1
	}
	config.Expected = v.Expected
	if config.Expected < 0 {
		config.Expected = 0
	}
	config.MaxRTT = int64(v.MaxRTT)
	if config.MaxRTT < 0 {
		config.MaxRTT = 0
	}
	config.Baselines = make([]int64, 0)
	for _, b := range v.Baselines {
		if b <= 0 {
			continue
		}
		config.Baselines = append(config.Baselines, int64(b))
	}
	return config, nil
}
