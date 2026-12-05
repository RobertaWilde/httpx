package runner

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/httpx/common/assetidentity"
)

type assetChainItem struct {
	RequestURL string
}

// mergeScanResults runs the single pre-output identity merge, writes the
// asset-fingerprint-merge-group report, and annotates every result in place.
func (r *Runner) mergeScanResults(results []Result) *assetidentity.Report {
	observations := make([]assetidentity.Observation, len(results))
	for index := range results {
		observations[index] = resultToAssetObservation(&results[index], index)
	}

	report := assetidentity.Merge(observations)
	for index := range results {
		assignment := report.Assignments[index]
		results[index].AssetID = assignment.AssetID
		results[index].MergeGroupID = assignment.MergeGroupID
		results[index].MergeConfidence = assignment.Confidence
		results[index].MergeReasons = assignment.Reasons
		results[index].MergeEvidence = assignment.Basis
	}

	r.writeAssetMergeReport(report)
	return report
}

func resultToAssetObservation(result *Result, index int) assetidentity.Observation {
	chain := assetChainItems(result)
	observation := assetidentity.Observation{
		ID:            assetResultID(index),
		URL:           result.URL,
		Host:          result.Host,
		Port:          result.Port,
		Scheme:        result.Scheme,
		Endpoints:     assetResultEndpoints(result, chain),
		Signals:       assetResultSignals(result, chain),
		RedirectEdges: assetResultRedirectEdges(chain),
	}
	return observation
}

func assetResultID(index int) string {
	return "result-" + strconv.Itoa(index+1)
}

func assetChainItems(result *Result) []assetChainItem {
	if result.Response != nil && len(result.Response.Chain) > 0 {
		chain := make([]assetChainItem, 0, len(result.Response.Chain))
		for _, item := range result.Response.Chain {
			chain = append(chain, assetChainItem{RequestURL: item.RequestURL})
		}
		return chain
	}
	chain := make([]assetChainItem, 0, len(result.Chain))
	for _, item := range result.Chain {
		chain = append(chain, assetChainItem{RequestURL: item.RequestURL})
	}
	return chain
}

func assetResultEndpoints(result *Result, chain []assetChainItem) []string {
	endpoints := make([]string, 0, len(chain)+2)
	add := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		key := assetidentity.CanonicalEndpoint(raw)
		for _, existing := range endpoints {
			if existing == key {
				return
			}
		}
		endpoints = append(endpoints, key)
	}
	add(result.URL)
	add(result.FinalURL)
	for _, item := range chain {
		add(item.RequestURL)
	}
	return endpoints
}

func assetResultSignals(result *Result, chain []assetChainItem) []assetidentity.Signal {
	signals := make([]assetidentity.Signal, 0, 6)
	if signal, ok := assetCertificateSignal(result); ok {
		signals = append(signals, signal)
	}
	if result.FavIconMD5 != "" {
		signals = append(signals, assetidentity.Signal{
			Kind:      assetidentity.Favicon,
			Algorithm: "md5",
			Value:     result.FavIconMD5,
		})
	}
	if result.FavIconMMH3 != "" {
		signals = append(signals, assetidentity.Signal{
			Kind:      assetidentity.Favicon,
			Algorithm: "mmh3",
			Value:     result.FavIconMMH3,
		})
	}
	if result.JarmHash != "" {
		signals = append(signals, assetidentity.Signal{
			Kind:      assetidentity.TLSFingerprint,
			Algorithm: "jarm",
			Value:     result.JarmHash,
		})
	}
	if signature, ok := redirectChainSignature(chain); ok {
		signals = append(signals, assetidentity.Signal{
			Kind:      assetidentity.RedirectChain,
			Algorithm: "sha256",
			Value:     signature,
		})
	}
	return signals
}

func assetCertificateSignal(result *Result) (assetidentity.Signal, bool) {
	if result.TLSData != nil {
		hashes := result.TLSData.CertificateResponse.FingerprintHash
		switch {
		case hashes.SHA256 != "":
			return assetidentity.Signal{Kind: assetidentity.Certificate, Algorithm: "sha256", Value: hashes.SHA256}, true
		case hashes.SHA1 != "":
			return assetidentity.Signal{Kind: assetidentity.Certificate, Algorithm: "sha1", Value: hashes.SHA1}, true
		case hashes.MD5 != "":
			return assetidentity.Signal{Kind: assetidentity.Certificate, Algorithm: "md5", Value: hashes.MD5}, true
		}
	}
	if result.Response != nil && result.Response.CertificateSHA256 != "" {
		return assetidentity.Signal{
			Kind:      assetidentity.Certificate,
			Algorithm: "sha256",
			Value:     result.Response.CertificateSHA256,
		}, true
	}
	return assetidentity.Signal{}, false
}

func assetResultRedirectEdges(chain []assetChainItem) []assetidentity.RedirectEdge {
	if len(chain) < 2 {
		return nil
	}
	edges := make([]assetidentity.RedirectEdge, 0, len(chain)-1)
	for index := 0; index+1 < len(chain); index++ {
		if chain[index].RequestURL == "" || chain[index+1].RequestURL == "" {
			continue
		}
		edges = append(edges, assetidentity.RedirectEdge{
			Source: chain[index].RequestURL,
			Target: chain[index+1].RequestURL,
		})
	}
	return edges
}

func redirectChainSignature(chain []assetChainItem) (string, bool) {
	if len(chain) < 2 {
		return "", false
	}
	hasher := sha256.New()
	for _, item := range chain {
		_, _ = hasher.Write([]byte(item.RequestURL))
		_, _ = hasher.Write([]byte{0})
	}
	return hex.EncodeToString(hasher.Sum(nil)), true
}

func (r *Runner) writeAssetMergeReport(report *assetidentity.Report) {
	reportPath := r.options.AssetMergeReport
	if reportPath == "" && r.options.Output != "" {
		reportPath = r.options.Output + ".asset-identity.json"
	}
	if reportPath == "" {
		return
	}
	if directory := filepath.Dir(reportPath); directory != "." && directory != "" {
		if err := os.MkdirAll(directory, 0o755); err != nil {
			gologger.Warning().Msgf("Could not create asset merge report directory %s: %s", directory, err)
			return
		}
	}
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		gologger.Warning().Msgf("Could not encode asset merge report: %s", err)
		return
	}
	if err := os.WriteFile(reportPath, data, 0o644); err != nil {
		gologger.Warning().Msgf("Could not write asset merge report %s: %s", reportPath, err)
		return
	}
	gologger.Info().Msgf("Asset identity table written to %s (%d assets, %d groups, %d merged groups)",
		reportPath, report.AssetCount, report.GroupCount, report.MergedGroupCount)
}
