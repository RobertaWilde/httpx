package assetidentity

import (
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestMergeMissingFingerprintsAreRetained(t *testing.T) {
	observations := []Observation{
		{ID: "http-default", URL: "http://same.example:80/"},
		{ID: "http-alt", URL: "http://same.example:8080/"},
		{
			ID: "empty-signals",
			Signals: []Signal{
				{Kind: Certificate, Algorithm: "sha256", Value: ""},
				{Kind: Favicon, Algorithm: "mmh3", Value: "   "},
				{Kind: TLSFingerprint, Algorithm: "jarm", Value: ""},
			},
		},
	}

	report := Merge(observations)

	require.Equal(t, 3, report.AssetCount)
	require.Equal(t, 3, report.GroupCount)
	require.Equal(t, 0, report.MergedGroupCount)
	require.Equal(t, 0, report.MergedAssetCount)
	require.Len(t, report.Fingerprints, 0)
	require.Len(t, report.AssetFingerprints, 0)

	groupIDs := make(map[string]struct{}, len(report.Groups))
	for _, group := range report.Groups {
		require.Equal(t, statusStandalone, group.Status)
		require.Equal(t, confidenceNone, group.Confidence)
		require.Len(t, group.AssetIDs, 1)
		_, exists := groupIDs[group.ID]
		require.False(t, exists, "group ID must be unique: %s", group.ID)
		groupIDs[group.ID] = struct{}{}
	}

	for _, assignment := range report.Assignments {
		require.Empty(t, assignment.Basis)
		require.Empty(t, assignment.Reasons)
		require.NotEmpty(t, assignment.MergeGroupID)
	}
}

func TestMergeAllFingerprintsIdentical(t *testing.T) {
	first := Observation{
		ID:     "same-host-443",
		URL:    "https://same.example:443/",
		Host:   "same.example",
		Port:   "443",
		Scheme: "https",
		Signals: []Signal{
			{Kind: Certificate, Algorithm: "sha256", Value: "AA:BB:CC:01"},
			{Kind: Favicon, Algorithm: "mmh3", Value: "1494302000"},
			{Kind: Favicon, Algorithm: "md5", Value: "d41d8cd98f00b204e9800998ecf8427e"},
			{Kind: TLSFingerprint, Algorithm: "jarm", Value: "jarm-identical-fingerprint"},
			{Kind: RedirectChain, Algorithm: "sha256", Value: "chain-identical-signature"},
		},
	}
	second := Observation{
		ID:     "same-host-8443",
		URL:    "https://same.example:8443/",
		Host:   "same.example",
		Port:   "8443",
		Scheme: "https",
		Signals: []Signal{
			{Kind: Certificate, Algorithm: "sha256", Value: "aabbcc01"},
			{Kind: Favicon, Algorithm: "mmh3", Value: "1494302000"},
			{Kind: Favicon, Algorithm: "md5", Value: "D41D8CD98F00B204E9800998ECF8427E"},
			{Kind: TLSFingerprint, Algorithm: "jarm", Value: "JARM-IDENTICAL-FINGERPRINT"},
			{Kind: RedirectChain, Algorithm: "sha256", Value: "chain-identical-signature"},
		},
	}

	report := Merge([]Observation{first, second})

	require.Equal(t, 2, report.AssetCount)
	require.Equal(t, 1, report.GroupCount)
	require.Equal(t, 1, report.MergedGroupCount)
	require.Equal(t, 2, report.MergedAssetCount)
	require.Len(t, report.Groups, 1)
	group := report.Groups[0]
	require.Equal(t, statusMerged, group.Status)
	require.Equal(t, confidenceHigh, group.Confidence)
	require.ElementsMatch(t, []string{first.ID, second.ID}, group.AssetIDs)

	kinds := make(map[Kind]int)
	for _, evidence := range group.Basis {
		kinds[evidence.Kind]++
		require.NotEmpty(t, evidence.Reason)
	}
	require.Contains(t, kinds, Certificate)
	require.Contains(t, kinds, Favicon)
	require.Contains(t, kinds, TLSFingerprint)
	require.Contains(t, kinds, RedirectChain)

	require.Len(t, report.Fingerprints, 5, "normalized certificate and MD5 values must deduplicate")
	require.Len(t, report.AssetFingerprints, 10)
	require.Len(t, report.AssetFingerprintGroups, 10)
	for _, row := range report.AssetFingerprintGroups {
		require.Equal(t, group.ID, row.MergeGroupID)
		require.NotEmpty(t, row.FingerprintID)
	}

	require.Equal(t, report.Assignments[0].MergeGroupID, report.Assignments[1].MergeGroupID)
	require.Len(t, report.Assignments[0].Reasons, len(group.Basis))
}

func TestMergePartialFingerprints(t *testing.T) {
	t.Run("shared certificate merges across ports", func(t *testing.T) {
		report := Merge([]Observation{
			{ID: "a", URL: "https://host.example:443/", Signals: []Signal{{Kind: Certificate, Algorithm: "sha256", Value: "cert-shared"}}},
			{ID: "b", URL: "https://host.example:8443/", Signals: []Signal{{Kind: Certificate, Algorithm: "sha256", Value: "cert-shared"}}},
			{ID: "c", URL: "https://other.example:443/", Signals: []Signal{{Kind: Certificate, Algorithm: "sha256", Value: "cert-other"}}},
		})
		require.Equal(t, 2, report.GroupCount)
		require.Equal(t, 1, report.MergedGroupCount)
		require.Equal(t, 2, report.MergedAssetCount)
	})

	tests := []struct {
		name         string
		observations []Observation
		wantMerged   int
	}{
		{
			name: "shared favicon only",
			observations: []Observation{
				{ID: "a", Signals: []Signal{{Kind: Favicon, Algorithm: "mmh3", Value: "fav-shared"}}},
				{ID: "b", Signals: []Signal{{Kind: Favicon, Algorithm: "mmh3", Value: "fav-shared"}}},
			},
			wantMerged: 1,
		},
		{
			name: "shared TLS fingerprint only",
			observations: []Observation{
				{ID: "a", Signals: []Signal{{Kind: TLSFingerprint, Algorithm: "jarm", Value: "tls-shared"}}},
				{ID: "b", Signals: []Signal{{Kind: TLSFingerprint, Algorithm: "jarm", Value: "tls-shared"}}},
			},
			wantMerged: 1,
		},
		{
			name: "shared redirect chain signature only",
			observations: []Observation{
				{ID: "a", Signals: []Signal{{Kind: RedirectChain, Algorithm: "sha256", Value: "chain-shared"}}},
				{ID: "b", Signals: []Signal{{Kind: RedirectChain, Algorithm: "sha256", Value: "chain-shared"}}},
			},
			wantMerged: 1,
		},
		{
			name: "direct redirect edge connects ports",
			observations: []Observation{
				{
					ID:        "http-80",
					URL:       "http://shop.example/",
					Endpoints: []string{"http://shop.example/"},
					RedirectEdges: []RedirectEdge{{
						Source: "http://shop.example/",
						Target: "https://shop.example:8443/",
					}},
				},
				{
					ID:        "https-8443",
					URL:       "https://shop.example:8443/",
					Endpoints: []string{"https://shop.example:8443/"},
				},
			},
			wantMerged: 1,
		},
		{
			name: "no shared identity stays separate",
			observations: []Observation{
				{ID: "a", Signals: []Signal{{Kind: Certificate, Algorithm: "sha256", Value: "cert-a"}}},
				{ID: "b", Signals: []Signal{{Kind: Favicon, Algorithm: "mmh3", Value: "fav-b"}}},
				{ID: "c", Signals: []Signal{{Kind: TLSFingerprint, Algorithm: "jarm", Value: "tls-c"}}},
			},
			wantMerged: 0,
		},
		{
			name: "partial overlaps transitively merge three assets",
			observations: []Observation{
				{ID: "a", Signals: []Signal{{Kind: Certificate, Algorithm: "sha256", Value: "overlap-cert"}}},
				{
					ID: "b",
					Signals: []Signal{
						{Kind: Certificate, Algorithm: "sha256", Value: "overlap-cert"},
						{Kind: Favicon, Algorithm: "mmh3", Value: "overlap-favicon"},
					},
				},
				{ID: "c", Signals: []Signal{{Kind: Favicon, Algorithm: "mmh3", Value: "overlap-favicon"}}},
			},
			wantMerged: 1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			report := Merge(tc.observations)
			require.Equal(t, tc.wantMerged, report.MergedGroupCount)
			if tc.wantMerged == 1 && len(tc.observations) > 2 {
				require.Equal(t, len(tc.observations), report.Groups[0].AssetCount)
				require.Len(t, report.Groups, 1)
			}
		})
	}
}

func TestRegistryConcurrentWritesBuildsOneGroup(t *testing.T) {
	registry := NewRegistry()
	const goroutines = 16
	const perGoroutine = 250

	var wg sync.WaitGroup
	for goroutine := 0; goroutine < goroutines; goroutine++ {
		wg.Add(1)
		go func(goroutine int) {
			defer wg.Done()
			for item := 0; item < perGoroutine; item++ {
				index := goroutine*perGoroutine + item
				registry.Add(Observation{
					ID: fmt.Sprintf("concurrent-asset-%05d", index),
					Signals: []Signal{{
						Kind:      Certificate,
						Algorithm: "sha256",
						Value:     "concurrent-shared-certificate",
					}},
				})
			}
		}(goroutine)
	}
	wg.Wait()

	require.Equal(t, goroutines*perGoroutine, registry.Len())
	report := registry.Merge()
	require.Equal(t, 1, report.MergedGroupCount)
	require.Equal(t, goroutines*perGoroutine, report.MergedAssetCount)
	require.Len(t, report.Groups, 1)
	require.Len(t, report.Groups[0].AssetIDs, goroutines*perGoroutine)
	require.Len(t, report.Groups[0].Basis, 1)
}

func TestMerge100000Performance(t *testing.T) {
	if raceDetectorEnabled {
		t.Skip("performance threshold is measured without the race detector")
	}
	observations := makeBudgetPerformanceObservations(100000)

	start := time.Now()
	report := Merge(observations)
	elapsed := time.Since(start)

	t.Logf("merged 100000 assets in %s; set ASSET_IDENTITY_PERF_GATE=1 to enforce 800ms", elapsed)
	require.Equal(t, 100000, report.AssetCount)
	require.Equal(t, 50000, report.MergedGroupCount)
	require.Equal(t, 100000, report.MergedAssetCount)
	if os.Getenv("ASSET_IDENTITY_PERF_GATE") == "1" {
		require.Less(t, elapsed, 800*time.Millisecond)
	}
}

func BenchmarkMerge100000(b *testing.B) {
	observations := makeHeavyPerformanceObservations(100000)
	b.ReportAllocs()
	b.ResetTimer()
	for iteration := 0; iteration < b.N; iteration++ {
		report := Merge(observations)
		if report.AssetCount != 100000 {
			b.Fatalf("unexpected asset count %d", report.AssetCount)
		}
	}
}

func makeBudgetPerformanceObservations(count int) []Observation {
	observations := make([]Observation, count)
	kinds := []Kind{Certificate, Favicon, TLSFingerprint, RedirectChain}
	algorithms := []string{"sha256", "mmh3", "jarm", "sha256"}
	for index := 0; index < count; index++ {
		pair := index / 2
		signalKind := kinds[pair%len(kinds)]
		algorithm := algorithms[pair%len(algorithms)]
		value := fmt.Sprintf("%064x", pair)
		if signalKind == Favicon {
			value = fmt.Sprintf("%d", 100000+pair)
		}
		if signalKind == TLSFingerprint {
			value = "jarm-" + value
		}
		port := 443
		if index%2 == 1 {
			port = 8443
		}
		observations[index] = Observation{
			ID:     fmt.Sprintf("budget-asset-%06d", index),
			URL:    fmt.Sprintf("https://host-%06d.example:%d/", pair, port),
			Host:   fmt.Sprintf("host-%06d.example", pair),
			Port:   fmt.Sprintf("%d", port),
			Scheme: "https",
			Signals: []Signal{{
				Kind:      signalKind,
				Algorithm: algorithm,
				Value:     value,
			}},
		}
	}
	return observations
}

func makeHeavyPerformanceObservations(count int) []Observation {
	observations := make([]Observation, count)
	for index := 0; index < count; index++ {
		pair := index / 2
		port := 443
		if index%2 == 1 {
			port = 8443
		}
		observations[index] = Observation{
			ID:     fmt.Sprintf("perf-asset-%06d", index),
			URL:    fmt.Sprintf("https://host-%06d.example:%d/", pair, port),
			Host:   fmt.Sprintf("host-%06d.example", pair),
			Port:   fmt.Sprintf("%d", port),
			Scheme: "https",
			Signals: []Signal{
				{Kind: Certificate, Algorithm: "sha256", Value: fmt.Sprintf("%064x", pair)},
				{Kind: Favicon, Algorithm: "mmh3", Value: fmt.Sprintf("%d", 100000+pair)},
				{Kind: TLSFingerprint, Algorithm: "jarm", Value: fmt.Sprintf("jarm-%064x", pair)},
				{Kind: RedirectChain, Algorithm: "sha256", Value: fmt.Sprintf("chain-%064x", pair)},
			},
		}
	}
	return observations
}
