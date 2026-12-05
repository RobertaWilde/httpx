package runner

import (
	"crypto/tls"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/projectdiscovery/httpx/common/assetidentity"
	"github.com/projectdiscovery/httpx/common/httpx"
	"github.com/stretchr/testify/require"
)

func TestMergeScanResultsAnnotatesReportAndOutputCompatibility(t *testing.T) {
	reportPath := filepath.Join(t.TempDir(), "asset-identity.json")
	r := &Runner{options: &Options{AssetMergeReport: reportPath}}
	sharedCertificate := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	results := []Result{
		{
			URL:      "https://asset.example:443/",
			Host:     "asset.example",
			Port:     "443",
			Scheme:   "https",
			Response: &httpx.Response{CertificateSHA256: sharedCertificate},
		},
		{
			URL:         "https://asset.example:8443/",
			Host:        "asset.example",
			Port:        "8443",
			Scheme:      "https",
			FavIconMMH3: "1494302000",
			Response:    &httpx.Response{CertificateSHA256: sharedCertificate},
		},
		{
			URL:    "https://other.example:443/",
			Host:   "other.example",
			Port:   "443",
			Scheme: "https",
		},
	}

	report := r.mergeScanResults(results)

	require.Equal(t, 3, report.AssetCount)
	require.Equal(t, 2, report.GroupCount)
	require.Equal(t, 1, report.MergedGroupCount)
	require.Equal(t, 2, report.MergedAssetCount)
	require.Equal(t, results[0].MergeGroupID, results[1].MergeGroupID)
	require.NotEqual(t, results[0].MergeGroupID, results[2].MergeGroupID)
	require.Equal(t, "high", results[0].MergeConfidence)
	require.Equal(t, "none", results[2].MergeConfidence)
	require.Len(t, results[0].MergeEvidence, 1)
	require.Equal(t, assetidentity.Certificate, results[0].MergeEvidence[0].Kind)
	require.Empty(t, results[2].MergeEvidence)
	require.Contains(t, results[0].MergeReasons[0], "certificate")

	reportData, err := os.ReadFile(reportPath)
	require.NoError(t, err)
	var decoded assetidentity.Report
	require.NoError(t, json.Unmarshal(reportData, &decoded))
	require.Len(t, decoded.Assets, 3)
	require.Len(t, decoded.Groups, 2)
	require.Len(t, decoded.AssetFingerprintGroups, 3)
	for _, row := range decoded.AssetFingerprintGroups {
		require.Equal(t, results[0].MergeGroupID, row.MergeGroupID)
	}

	jsonRow := results[0].JSON(nil)
	require.Contains(t, jsonRow, `"asset_id":"result-1"`)
	require.Contains(t, jsonRow, `"merge_group_id":"`+results[0].MergeGroupID+`"`)
	require.Contains(t, jsonRow, `"merge_evidence":`)

	csvHeader := Result{}.CSVHeader()
	require.Contains(t, csvHeader, "asset_id")
	require.Contains(t, csvHeader, "merge_group_id")
	require.Contains(t, csvHeader, "merge_reasons")
	csvRow := results[0].CSVRow(nil)
	require.Contains(t, csvRow, results[0].MergeGroupID)
}

func TestRunEnumerationMergesSameCertificateAcrossPorts(t *testing.T) {
	certificate := selfSignedCertificate(t, "asset-identity.test")
	tlsConfig := &tls.Config{Certificates: []tls.Certificate{certificate}}
	handler := titleHandler("identity")
	firstServer := serve(t, listen(t, "127.0.0.1:0"), handler, tlsConfig)
	secondServer := serve(t, listen(t, "127.0.0.1:0"), handler, tlsConfig)

	var (
		mu      sync.Mutex
		results []Result
	)
	reportPath := filepath.Join(t.TempDir(), "asset-identity.json")
	options := &Options{
		Threads:          1,
		RateLimit:        10,
		Retries:          0,
		Timeout:          5,
		Methods:          "GET",
		Delay:            -1,
		AssetMerge:       true,
		AssetMergeReport: reportPath,
		InputTargetHost:  []string{firstServer.URL, secondServer.URL},
		OnResult: func(result Result) {
			if result.Err != nil || result.URL == "" {
				return
			}
			mu.Lock()
			results = append(results, result)
			mu.Unlock()
		},
	}
	require.NoError(t, options.ValidateOptions())

	runner, err := New(options)
	require.NoError(t, err)
	defer runner.Close()
	runner.RunEnumeration()

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, results, 2)
	require.Equal(t, results[0].MergeGroupID, results[1].MergeGroupID)
	require.NotEmpty(t, results[0].MergeEvidence)
	require.Equal(t, "high", results[0].MergeConfidence)

	reportData, err := os.ReadFile(reportPath)
	require.NoError(t, err)
	var report assetidentity.Report
	require.NoError(t, json.Unmarshal(reportData, &report))
	require.Equal(t, 1, report.MergedGroupCount)
	require.Equal(t, 2, report.MergedAssetCount)
	require.Contains(t, report.Groups[0].Basis[0].Reason, "certificate")
}
