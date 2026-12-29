package saasmon

import (
	"errors"
	"fmt"
	"math"

	"github.com/mustra-dev/mustra/internal/proto"
)

// The experience score, 0 to 100, for one app on one endpoint or across
// the fleet over a period. It is computed from the period's summed
// histograms and counters, never by averaging other scores: the fleet's
// score is that of every page load in the fleet, so one endpoint with two
// page loads cannot weigh as much as one with two thousand.
//
//	score = 100 × (0.30·ramp(p75 TTFB,  800 ms, 1800 ms)
//	             + 0.30·ramp(p75 load, 3000 ms, 8000 ms)
//	             + 0.30·ramp(error rate, 1 %, 10 %)
//	             + 0.10·ramp(JS errors per page load, 1, 5))
//
// Those are the defaults; each app may have thresholds and weights of its
// own (Scoring).
//
// ramp(v, good, poor) is 1 at or below good, 0 at or above poor, and
// linear between. The TTFB thresholds are Core Web Vitals' own; the load
// thresholds are looser, because a SaaS app's load event waits for far
// more than its first paint. The error rate is main-frame 5xx responses,
// main-frame loads that failed outright, and XHR/fetch 5xx and failures,
// over main-frame loads plus XHR/fetch requests. 4xx responses are shown
// but not scored: a signed-out API answering 401 is how many apps work.
// JS errors weigh least, since many pages throw harmlessly all day.
// Changes of view inside a page are shown but not scored either: only some
// endpoints time them, and what ends one is an estimate.
//
// Below MinNavigations page loads there is no score: two slow loads say
// nothing about an app.

// Thresholds, in milliseconds for timings and as fractions for rates.
const (
	TTFBGoodMs      = 800
	TTFBPoorMs      = 1800
	LoadGoodMs      = 3000
	LoadPoorMs      = 8000
	ErrorRateGood   = 0.01
	ErrorRatePoor   = 0.10
	JSPerNavGood    = 1.0
	JSPerNavPoor    = 5.0
	MinNavigations  = 5
	BandGoodAtLeast = 85
	BandFairAtLeast = 60
)

// Scoring is what one app's score is computed with. Each measure earns its
// whole weight at or below good, nothing at or above poor, and a share in
// between. It is replaced whole.
type Scoring struct {
	// TTFBGoodMs and TTFBPoorMs judge the 75th percentile of time to first
	// byte, in milliseconds, 1-20000; good is below poor.
	TTFBGoodMs int `json:"ttfb_good_ms" api:"required"`
	TTFBPoorMs int `json:"ttfb_poor_ms" api:"required"`
	// LoadGoodMs and LoadPoorMs judge the 75th percentile of load time the
	// same way.
	LoadGoodMs int `json:"load_good_ms" api:"required"`
	LoadPoorMs int `json:"load_poor_ms" api:"required"`
	// ErrorRateGood and ErrorRatePoor are fractions, 0-1: 0.01 is 1%.
	ErrorRateGood float64 `json:"error_rate_good" api:"required"`
	ErrorRatePoor float64 `json:"error_rate_poor" api:"required"`
	// JSPerNavGood and JSPerNavPoor are script errors per page load, 0-100.
	JSPerNavGood float64 `json:"js_errors_good" api:"required"`
	JSPerNavPoor float64 `json:"js_errors_poor" api:"required"`
	// The weights are percentages that add up to 100; 0 leaves a measure
	// out of the score.
	WeightTTFB   int `json:"weight_ttfb" api:"required"`
	WeightLoad   int `json:"weight_load" api:"required"`
	WeightErrors int `json:"weight_errors" api:"required"`
	WeightJS     int `json:"weight_js_errors" api:"required"`
}

// DefaultScoring is what an app is scored with until it is given its own.
var DefaultScoring = Scoring{
	TTFBGoodMs: TTFBGoodMs, TTFBPoorMs: TTFBPoorMs, LoadGoodMs: LoadGoodMs, LoadPoorMs: LoadPoorMs,
	ErrorRateGood: ErrorRateGood, ErrorRatePoor: ErrorRatePoor, JSPerNavGood: JSPerNavGood, JSPerNavPoor: JSPerNavPoor,
	WeightTTFB: 30, WeightLoad: 30, WeightErrors: 30, WeightJS: 10,
}

// maxJSPerNav bounds the script error thresholds.
const maxJSPerNav = 100

// Validate reports why sc cannot score an app.
func (sc Scoring) Validate() error {
	// Slower than the last bucket bound is one bucket, so a threshold past
	// it could not be told from one at it.
	maxMs := float64(proto.SaaSBucketsMs[len(proto.SaaSBucketsMs)-1])
	for _, t := range []struct {
		good, poor string
		g, p       float64
		min, max   float64
	}{
		{"ttfb_good_ms", "ttfb_poor_ms", float64(sc.TTFBGoodMs), float64(sc.TTFBPoorMs), 1, maxMs},
		{"load_good_ms", "load_poor_ms", float64(sc.LoadGoodMs), float64(sc.LoadPoorMs), 1, maxMs},
		{"error_rate_good", "error_rate_poor", sc.ErrorRateGood, sc.ErrorRatePoor, 0, 1},
		{"js_errors_good", "js_errors_poor", sc.JSPerNavGood, sc.JSPerNavPoor, 0, maxJSPerNav},
	} {
		if !(t.g >= t.min && t.p <= t.max) {
			return fmt.Errorf("%s and %s must be %g-%g", t.good, t.poor, t.min, t.max)
		}
		if !(t.g < t.p) {
			return fmt.Errorf("%s must be below %s", t.good, t.poor)
		}
	}
	sum := 0
	for _, w := range []int{sc.WeightTTFB, sc.WeightLoad, sc.WeightErrors, sc.WeightJS} {
		if w < 0 || w > 100 {
			return errors.New("each weight must be 0-100")
		}
		sum += w
	}
	if sum != 100 {
		return fmt.Errorf("the weights must add up to 100, not %d", sum)
	}
	return nil
}

// Totals are summed aggregates.
type Totals struct {
	Navigations int64   `json:"navigations"`
	Nav4xx      int64   `json:"nav_4xx"`
	Nav5xx      int64   `json:"nav_5xx"`
	NavFailed   int64   `json:"nav_failed"`
	Requests    int64   `json:"requests"`
	Req4xx      int64   `json:"req_4xx"`
	Req5xx      int64   `json:"req_5xx"`
	ReqFailed   int64   `json:"req_failed"`
	JSErrors    int64   `json:"js_errors"`
	TTFBHist    []int64 `json:"-"`
	DCLHist     []int64 `json:"-"`
	LoadHist    []int64 `json:"-"`
	// RouteChanges and RouteHist are changes of view inside a page.
	RouteChanges int64   `json:"route_changes"`
	RouteHist    []int64 `json:"-"`
}

// Add sums one aggregate into t.
func (t *Totals) Add(a proto.SaaSAggregate) {
	t.Navigations += int64(a.Navigations)
	t.Nav4xx += int64(a.Nav4xx)
	t.Nav5xx += int64(a.Nav5xx)
	t.NavFailed += int64(a.NavFailed)
	t.Requests += int64(a.Requests)
	t.Req4xx += int64(a.Req4xx)
	t.Req5xx += int64(a.Req5xx)
	t.ReqFailed += int64(a.ReqFailed)
	t.JSErrors += int64(a.JSErrors)
	t.TTFBHist = addHist64(t.TTFBHist, a.TTFBHist)
	t.DCLHist = addHist64(t.DCLHist, a.DCLHist)
	t.LoadHist = addHist64(t.LoadHist, a.LoadHist)
	t.RouteChanges += int64(a.RouteChanges)
	t.RouteHist = addHist64(t.RouteHist, a.RouteHist)
}

func addHist64(into []int64, h []int) []int64 {
	if len(into) < proto.SaaSHistogramLen {
		into = append(into, make([]int64, proto.SaaSHistogramLen-len(into))...)
	}
	for i, c := range h {
		if i < len(into) {
			into[i] += int64(c)
		}
	}
	return into
}

// Percentile estimates the p-th percentile (0 < p ≤ 1), in milliseconds,
// of a histogram over proto.SaaSBucketsMs, interpolating linearly inside
// the bucket the rank falls in. The estimate never leaves that bucket, so
// whether it is above or below a bucket bound — and every default threshold
// is one — is exact. Ranks in the overflow bucket report its lower bound.
// ok is false for an empty histogram.
func Percentile(hist []int64, p float64) (ms float64, ok bool) {
	var total int64
	for _, c := range hist {
		total += c
	}
	if total == 0 || p <= 0 {
		return 0, false
	}
	rank := float64(p * float64(total)) // converted for the same reason as in Compute
	var cum float64
	for i, c := range hist {
		if c == 0 {
			continue
		}
		next := cum + float64(c)
		if next >= rank {
			lower := 0.0
			if i > 0 {
				lower = float64(proto.SaaSBucketsMs[i-1])
			}
			if i >= len(proto.SaaSBucketsMs) {
				return lower, true
			}
			upper := float64(proto.SaaSBucketsMs[i])
			return lower + (upper-lower)*(rank-cum)/float64(c), true
		}
		cum = next
	}
	return float64(proto.SaaSBucketsMs[len(proto.SaaSBucketsMs)-1]), true
}

// Result is a scored Totals.
type Result struct {
	// Score is 0-100; nil when there were fewer than MinNavigations loads.
	Score *int `json:"score"`
	// Band is good, fair, poor, or no_data.
	Band      string   `json:"band"`
	TTFBP75Ms *float64 `json:"ttfb_p75_ms"`
	DCLP75Ms  *float64 `json:"dcl_p75_ms"`
	LoadP75Ms *float64 `json:"load_p75_ms"`
	// RouteP75Ms is the time a change of view inside a page took, from the
	// click to its last content, and RouteChanges how many were timed. Shown,
	// not scored; null where the extension is older than 1.1.0 or no change
	// was timed.
	RouteP75Ms   *float64 `json:"route_p75_ms"`
	RouteChanges int64    `json:"route_changes"`
	ErrorRate    float64  `json:"error_rate"`
	JSPerNav     float64  `json:"js_errors_per_navigation"`
	Navigations  int64    `json:"navigations"`
	Requests     int64    `json:"requests"`
	Nav4xx       int64    `json:"nav_4xx"`
	Nav5xx       int64    `json:"nav_5xx"`
	NavFailed    int64    `json:"nav_failed"`
	Req4xx       int64    `json:"req_4xx"`
	Req5xx       int64    `json:"req_5xx"`
	ReqFailed    int64    `json:"req_failed"`
	JSErrors     int64    `json:"js_errors"`
}

// ramp is 1 at or below good, 0 at or above poor, linear between.
func ramp(v, good, poor float64) float64 {
	switch {
	case v <= good:
		return 1
	case v >= poor:
		return 0
	}
	return (poor - v) / (poor - good)
}

// Compute scores t with sc; see the formula at the top of this file.
func Compute(t Totals, sc Scoring) Result {
	r := Result{Band: "no_data", Navigations: t.Navigations, Requests: t.Requests,
		Nav4xx: t.Nav4xx, Nav5xx: t.Nav5xx, NavFailed: t.NavFailed,
		Req4xx: t.Req4xx, Req5xx: t.Req5xx, ReqFailed: t.ReqFailed, JSErrors: t.JSErrors, RouteChanges: t.RouteChanges}
	p75 := func(h []int64) *float64 {
		if v, ok := Percentile(h, 0.75); ok {
			v = math.Round(v)
			return &v
		}
		return nil
	}
	r.TTFBP75Ms, r.DCLP75Ms, r.LoadP75Ms, r.RouteP75Ms = p75(t.TTFBHist), p75(t.DCLHist), p75(t.LoadHist), p75(t.RouteHist)
	if denom := t.Navigations + t.NavFailed + t.Requests; denom > 0 {
		r.ErrorRate = float64(t.Nav5xx+t.NavFailed+t.Req5xx+t.ReqFailed) / float64(denom)
		if r.ErrorRate > 1 {
			r.ErrorRate = 1
		}
	}
	if t.Navigations > 0 {
		r.JSPerNav = float64(t.JSErrors) / float64(t.Navigations)
	}
	if t.Navigations < MinNavigations {
		return r
	}
	// A load whose timing never arrived (the histogram is empty) is not
	// scored as fast: the component counts as neither good nor poor.
	ttfb, load := 0.5, 0.5
	if r.TTFBP75Ms != nil {
		ttfb = ramp(*r.TTFBP75Ms, float64(sc.TTFBGoodMs), float64(sc.TTFBPoorMs))
	}
	if r.LoadP75Ms != nil {
		load = ramp(*r.LoadP75Ms, float64(sc.LoadGoodMs), float64(sc.LoadPoorMs))
	}
	// The conversions keep arm64 from fusing each product into the sum, which
	// rounds differently and would score a tie one point off amd64.
	part := func(percent int, earned float64) float64 { return float64(float64(percent) / 100 * earned) }
	v := part(sc.WeightTTFB, ttfb) + part(sc.WeightLoad, load) +
		part(sc.WeightErrors, ramp(r.ErrorRate, sc.ErrorRateGood, sc.ErrorRatePoor)) +
		part(sc.WeightJS, ramp(r.JSPerNav, sc.JSPerNavGood, sc.JSPerNavPoor))
	score := int(math.Round(100 * v))
	r.Score = &score
	r.Band = Band(score)
	return r
}

// Band names a score's range.
func Band(score int) string {
	switch {
	case score >= BandGoodAtLeast:
		return "good"
	case score >= BandFairAtLeast:
		return "fair"
	}
	return "poor"
}
