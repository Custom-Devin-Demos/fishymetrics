/*
 * Copyright 2025 Comcast Cable Communications Management, LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package cert

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/comcast/fishymetrics/exporter"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
)

func TestCertInfoMarshalUnmarshal(t *testing.T) {
	now := time.Now()
	certInfo := CertInfo{
		Endpoint:     "example.com:443",
		ValidFrom:    now,
		ValidUntil:   now.Add(365 * 24 * time.Hour),
		DaysToExpire: 365.0,
		Issuer:       "CN=Test CA,O=Test Org",
	}

	data, err := json.Marshal(certInfo)
	assert.NoError(t, err)

	var decoded CertInfo
	err = json.Unmarshal(data, &decoded)
	assert.NoError(t, err)

	assert.Equal(t, certInfo.Endpoint, decoded.Endpoint)
	assert.Equal(t, certInfo.DaysToExpire, decoded.DaysToExpire)
	assert.Equal(t, certInfo.Issuer, decoded.Issuer)
}

func TestExportCertMetrics(t *testing.T) {
	deviceMetrics := exporter.NewDeviceMetrics()

	certPlugin := &CertPlugin{
		ChassisSerialNumber: "TEST123",
		Model:               "TestModel",
		DeviceMetrics:       deviceMetrics,
	}

	now := time.Now()
	validFrom := now.Add(-30 * 24 * time.Hour)
	validUntil := now.Add(335 * 24 * time.Hour)
	daysToExpire := validUntil.Sub(now).Hours() / 24

	certInfo := CertInfo{
		Endpoint:     "192.168.1.1:443",
		ValidFrom:    validFrom,
		ValidUntil:   validUntil,
		DaysToExpire: daysToExpire,
		Issuer:       "CN=Test Issuer,O=Test Organization",
	}

	body, err := json.Marshal(certInfo)
	assert.NoError(t, err)

	err = certPlugin.exportCertMetrics(body)
	assert.NoError(t, err)

	certMetrics := (*certPlugin.DeviceMetrics)["certMetrics"]

	validFromMetric := (*certMetrics)["certValidFrom"]
	assert.NotNil(t, validFromMetric)

	validUntilMetric := (*certMetrics)["certValidUntil"]
	assert.NotNil(t, validUntilMetric)

	daysToExpireMetric := (*certMetrics)["certDaysToExpire"]
	assert.NotNil(t, daysToExpireMetric)

	issuerMetric := (*certMetrics)["certIssuer"]
	assert.NotNil(t, issuerMetric)
}

func TestExportCertMetricsInvalidJSON(t *testing.T) {
	deviceMetrics := exporter.NewDeviceMetrics()

	certPlugin := &CertPlugin{
		ChassisSerialNumber: "TEST123",
		Model:               "TestModel",
		DeviceMetrics:       deviceMetrics,
	}

	invalidJSON := []byte("invalid json")
	err := certPlugin.exportCertMetrics(invalidJSON)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "error unmarshalling CertInfo")
}

func TestFetchCertInvalidURL(t *testing.T) {
	fetchFunc := FetchCert("://invalid-url", "invalid-host")
	_, err := fetchFunc()
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "error parsing target URL")
}

func TestFetchCertConnectionError(t *testing.T) {
	fetchFunc := FetchCert("https://localhost:99999", "localhost")
	_, err := fetchFunc()
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "error connecting to")
}

func TestCertMetricsDefinition(t *testing.T) {
	deviceMetrics := exporter.NewDeviceMetrics()

	certMetrics, ok := (*deviceMetrics)["certMetrics"]
	assert.True(t, ok, "certMetrics should exist in device metrics")
	assert.NotNil(t, certMetrics)

	expectedMetrics := []string{"certValidFrom", "certValidUntil", "certDaysToExpire", "certIssuer"}
	for _, metricName := range expectedMetrics {
		metric, exists := (*certMetrics)[metricName]
		assert.True(t, exists, "metric %s should exist", metricName)
		assert.NotNil(t, metric, "metric %s should not be nil", metricName)
	}
}

func TestCertMetricsLabels(t *testing.T) {
	deviceMetrics := exporter.NewDeviceMetrics()
	certMetrics := (*deviceMetrics)["certMetrics"]

	validFromMetric := (*certMetrics)["certValidFrom"]
	testMetric, err := validFromMetric.GetMetricWithLabelValues("serial123", "model123", "endpoint123")
	assert.NoError(t, err)
	assert.NotNil(t, testMetric)

	issuerMetric := (*certMetrics)["certIssuer"]
	testIssuerMetric, err := issuerMetric.GetMetricWithLabelValues("serial123", "model123", "endpoint123", "issuer123")
	assert.NoError(t, err)
	assert.NotNil(t, testIssuerMetric)
}

func TestCertMetricsCollect(t *testing.T) {
	deviceMetrics := exporter.NewDeviceMetrics()
	certMetrics := (*deviceMetrics)["certMetrics"]

	(*certMetrics)["certValidFrom"].WithLabelValues("serial1", "model1", "endpoint1").Set(1234567890)
	(*certMetrics)["certValidUntil"].WithLabelValues("serial1", "model1", "endpoint1").Set(1234567890)
	(*certMetrics)["certDaysToExpire"].WithLabelValues("serial1", "model1", "endpoint1").Set(365)
	(*certMetrics)["certIssuer"].WithLabelValues("serial1", "model1", "endpoint1", "Test Issuer").Set(1)

	ch := make(chan prometheus.Metric, 10)

	(*certMetrics)["certValidFrom"].Collect(ch)
	(*certMetrics)["certValidUntil"].Collect(ch)
	(*certMetrics)["certDaysToExpire"].Collect(ch)
	(*certMetrics)["certIssuer"].Collect(ch)

	close(ch)

	count := 0
	for range ch {
		count++
	}
	assert.Equal(t, 4, count, "should collect 4 metrics")
}
