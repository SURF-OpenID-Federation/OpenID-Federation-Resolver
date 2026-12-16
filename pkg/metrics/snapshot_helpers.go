package metrics

import (
	dto "github.com/prometheus/client_model/go"
)

func applyMetricFamily(snap *Snapshot, mf *dto.MetricFamily, cacheHits, cacheMisses, cacheSize, endpointCounts map[string]float64) {
	switch mf.GetName() {
	case "federation_resolver_uptime_seconds":
		snap.UptimeSeconds = gaugeValue(mf)
	case "federation_resolver_active_connections":
		snap.ActiveConnections = gaugeValue(mf)
	case "federation_resolver_requests_total":
		accumulateRequestMetrics(snap, mf, endpointCounts)
	case "federation_resolver_request_duration_seconds":
		accumulateDurationMetrics(snap, mf)
	case "federation_resolver_entity_resolutions_total":
		accumulateResolutionMetrics(&snap.Resolutions.EntityTotal, &snap.Resolutions.EntitySuccess, &snap.Resolutions.EntityError, mf)
	case "federation_resolver_trust_chain_resolutions_total":
		accumulateResolutionMetrics(&snap.Resolutions.ChainTotal, &snap.Resolutions.ChainSuccess, &snap.Resolutions.ChainError, mf)
	case "federation_resolver_errors_total":
		accumulateErrorMetrics(snap, mf)
	case "federation_resolver_cache_hits_total":
		accumulateCacheCounter(&snap.Cache.Hits, cacheHits, mf)
	case "federation_resolver_cache_misses_total":
		accumulateCacheCounter(&snap.Cache.Misses, cacheMisses, mf)
	case "federation_resolver_cache_size":
		for _, m := range mf.GetMetric() {
			cacheSize[labelMap(m)["cache_name"]] = gaugeMetricValue(m)
		}
	}
}

func accumulateRequestMetrics(snap *Snapshot, mf *dto.MetricFamily, endpointCounts map[string]float64) {
	for _, m := range mf.GetMetric() {
		n := counterValue(m)
		snap.HTTP.RequestsTotal += n
		labels := labelMap(m)
		endpointCounts[labels["method"]+" "+labels["endpoint"]] += n
		switch statusClass(labels["status"]) {
		case 2:
			snap.HTTP.Requests2xx += n
		case 4:
			snap.HTTP.Requests4xx += n
		case 5:
			snap.HTTP.Requests5xx += n
		}
	}
}

func accumulateDurationMetrics(snap *Snapshot, mf *dto.MetricFamily) {
	for _, m := range mf.GetMetric() {
		h := m.GetHistogram()
		if h == nil {
			continue
		}
		snap.HTTP.DurationCount += float64(h.GetSampleCount())
		snap.HTTP.DurationSum += h.GetSampleSum()
	}
}

func accumulateResolutionMetrics(total, success, errCount *float64, mf *dto.MetricFamily) {
	for _, m := range mf.GetMetric() {
		n := counterValue(m)
		*total += n
		if labelMap(m)["status"] == "success" {
			*success += n
		} else {
			*errCount += n
		}
	}
}

func accumulateErrorMetrics(snap *Snapshot, mf *dto.MetricFamily) {
	for _, m := range mf.GetMetric() {
		n := counterValue(m)
		snap.Errors.Total += n
		labels := labelMap(m)
		snap.Errors.ByType = append(snap.Errors.ByType, LabeledCount{
			Label: labels["error_type"] + " / " + labels["operation"],
			Count: n,
		})
	}
}

func accumulateCacheCounter(total *float64, byName map[string]float64, mf *dto.MetricFamily) {
	for _, m := range mf.GetMetric() {
		n := counterValue(m)
		*total += n
		byName[labelMap(m)["cache_name"]] += n
	}
}

func finalizeCacheSnapshot(snap *Snapshot, cacheHits, cacheMisses, cacheSize map[string]float64) {
	names := map[string]struct{}{}
	for k := range cacheHits {
		names[k] = struct{}{}
	}
	for k := range cacheMisses {
		names[k] = struct{}{}
	}
	for k := range cacheSize {
		names[k] = struct{}{}
	}
	for name := range names {
		if name == "" {
			continue
		}
		snap.Cache.ByName = append(snap.Cache.ByName, CacheByName{
			Name:   name,
			Size:   cacheSize[name],
			Hits:   cacheHits[name],
			Misses: cacheMisses[name],
		})
	}
	lookups := snap.Cache.Hits + snap.Cache.Misses
	if lookups > 0 {
		snap.Cache.HitRatio = snap.Cache.Hits / lookups
	}
}
