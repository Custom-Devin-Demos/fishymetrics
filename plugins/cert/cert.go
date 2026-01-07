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
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/url"
	"time"

	"github.com/comcast/fishymetrics/common"
	"github.com/comcast/fishymetrics/exporter"
	"github.com/comcast/fishymetrics/middleware/logging"
	"github.com/comcast/fishymetrics/pool"
	"go.uber.org/zap"
)

var (
	log *zap.Logger
)

// CertInfo holds the certificate information to be passed to the handler
type CertInfo struct {
	Endpoint     string    `json:"endpoint"`
	ValidFrom    time.Time `json:"validFrom"`
	ValidUntil   time.Time `json:"validUntil"`
	DaysToExpire float64   `json:"daysToExpire"`
	Issuer       string    `json:"issuer"`
}

// CertPlugin is the certificate monitoring plugin
type CertPlugin exporter.Exporter

// Apply implements the Plugin interface
func (c *CertPlugin) Apply(e *exporter.Exporter) error {
	var handlers []common.Handler

	log = zap.L()

	if e.GetPool() != nil {
		c.ChassisSerialNumber = e.ChassisSerialNumber
		c.DeviceMetrics = e.DeviceMetrics
		c.Model = e.Model

		handlers = append(handlers, c.exportCertMetrics)
		e.GetPool().AddTask(pool.NewTask(FetchCert(e.GetUrl(), e.GetHost()), e.GetUrl(), handlers))

		log.Debug("cert plugin added task for "+e.GetHost(),
			zap.Any("trace_id", e.GetContext().Value(logging.TraceIDKey("traceID"))))
	}

	return nil
}

// FetchCert returns a function that fetches SSL certificate information from the target
func FetchCert(targetURL, host string) func() ([]byte, error) {
	return func() ([]byte, error) {
		u, err := url.Parse(targetURL)
		if err != nil {
			return nil, fmt.Errorf("error parsing target URL: %v", err)
		}

		// Determine the port - default to 443 for HTTPS
		port := u.Port()
		if port == "" {
			port = "443"
		}

		address := u.Hostname() + ":" + port

		// Connect with TLS to get certificate information
		conn, err := tls.Dial("tcp", address, &tls.Config{
			InsecureSkipVerify: true,
		})
		if err != nil {
			return nil, fmt.Errorf("error connecting to %s: %v", address, err)
		}
		defer conn.Close()

		// Get the peer certificates
		certs := conn.ConnectionState().PeerCertificates
		if len(certs) == 0 {
			return nil, fmt.Errorf("no certificates found for %s", address)
		}

		// Use the first certificate (the server's certificate)
		cert := certs[0]

		// Calculate days to expiration
		daysToExpire := cert.NotAfter.Sub(time.Now()).Hours() / 24

		certInfo := CertInfo{
			Endpoint:     address,
			ValidFrom:    cert.NotBefore,
			ValidUntil:   cert.NotAfter,
			DaysToExpire: daysToExpire,
			Issuer:       cert.Issuer.String(),
		}

		return json.Marshal(certInfo)
	}
}

// exportCertMetrics processes the certificate data and sets Prometheus metrics
func (c *CertPlugin) exportCertMetrics(body []byte) error {
	var certInfo CertInfo
	var certMetrics = (*c.DeviceMetrics)["certMetrics"]

	err := json.Unmarshal(body, &certInfo)
	if err != nil {
		return fmt.Errorf("error unmarshalling CertInfo: %v", err)
	}

	// Set the certificate metrics
	(*certMetrics)["certValidFrom"].WithLabelValues(c.ChassisSerialNumber, c.Model, certInfo.Endpoint).Set(float64(certInfo.ValidFrom.Unix()))
	(*certMetrics)["certValidUntil"].WithLabelValues(c.ChassisSerialNumber, c.Model, certInfo.Endpoint).Set(float64(certInfo.ValidUntil.Unix()))
	(*certMetrics)["certDaysToExpire"].WithLabelValues(c.ChassisSerialNumber, c.Model, certInfo.Endpoint).Set(certInfo.DaysToExpire)
	(*certMetrics)["certIssuer"].WithLabelValues(c.ChassisSerialNumber, c.Model, certInfo.Endpoint, certInfo.Issuer).Set(1)

	return nil
}
