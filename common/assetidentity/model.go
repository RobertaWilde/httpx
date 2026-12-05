package assetidentity

// Kind identifies the source of an asset identity fingerprint.
type Kind string

const (
	// Certificate is the leaf certificate fingerprint (SHA-256 preferred).
	Certificate Kind = "certificate"
	// Favicon is an icon hash such as MMH3 or MD5.
	Favicon Kind = "favicon"
	// TLSFingerprint is a server TLS fingerprint such as JARM.
	TLSFingerprint Kind = "tls_fingerprint"
	// RedirectChain is a redirect-chain signature or a direct redirect edge.
	RedirectChain Kind = "redirect_chain"
)

// Strength describes how strongly a fingerprint identifies an asset.
type Strength string

const (
	Strong          Strength = "strong"
	Corroborating   Strength = "corroborating"
	UnknownStrength Strength = ""
)

// Signal is one non-empty identity fingerprint extracted from an observation.
type Signal struct {
	Kind      Kind     `json:"kind"`
	Algorithm string   `json:"algorithm,omitempty"`
	Value     string   `json:"value"`
	Strength  Strength `json:"strength,omitempty"`
}

// RedirectEdge is one transition in a redirect chain. Source and Target may
// be absolute URLs or canonical endpoint keys.
type RedirectEdge struct {
	Source string `json:"source"`
	Target string `json:"target"`
}

// Observation is one scanned endpoint or result row before identity merging.
type Observation struct {
	ID            string         `json:"id,omitempty"`
	URL           string         `json:"url,omitempty"`
	Host          string         `json:"host,omitempty"`
	Port          string         `json:"port,omitempty"`
	Scheme        string         `json:"scheme,omitempty"`
	Endpoints     []string       `json:"endpoints,omitempty"`
	Signals       []Signal       `json:"signals,omitempty"`
	RedirectEdges []RedirectEdge `json:"redirect_edges,omitempty"`
}

// Asset is a row in the asset table.
type Asset struct {
	ID             string   `json:"asset_id"`
	ObservationID  string   `json:"observation_id,omitempty"`
	URL            string   `json:"url,omitempty"`
	Host           string   `json:"host,omitempty"`
	Port           string   `json:"port,omitempty"`
	Scheme         string   `json:"scheme,omitempty"`
	EndpointKeys   []string `json:"endpoint_keys"`
	FingerprintIDs []string `json:"fingerprint_ids"`
	MergeGroupID   string   `json:"merge_group_id,omitempty"`
}

// Fingerprint is a distinct fingerprint value in the fingerprint table.
type Fingerprint struct {
	ID        string   `json:"fingerprint_id"`
	Kind      Kind     `json:"kind"`
	Algorithm string   `json:"algorithm,omitempty"`
	Value     string   `json:"value"`
	Strength  Strength `json:"strength"`
}

// AssetFingerprint is the many-to-many link between asset and fingerprint rows.
type AssetFingerprint struct {
	AssetID       string `json:"asset_id"`
	FingerprintID string `json:"fingerprint_id"`
}

// Evidence explains why assets were placed in the same merge group.
type Evidence struct {
	Kind        Kind     `json:"kind"`
	Algorithm   string   `json:"algorithm,omitempty"`
	Fingerprint string   `json:"fingerprint,omitempty"`
	Detail      string   `json:"detail,omitempty"`
	Reason      string   `json:"reason"`
	Strength    Strength `json:"strength"`
}

// MergeGroup is a row in the merge-group table. A standalone group keeps an
// asset that could not be connected to any other observation.
type MergeGroup struct {
	ID         string     `json:"merge_group_id"`
	AssetIDs   []string   `json:"asset_ids"`
	AssetCount int        `json:"asset_count"`
	Status     string     `json:"status"`
	Confidence string     `json:"confidence"`
	Basis      []Evidence `json:"basis"`
}

// AssetFingerprintGroupRow is the joined asset-fingerprint-merge-group table.
type AssetFingerprintGroupRow struct {
	AssetID          string `json:"asset_id"`
	FingerprintID    string `json:"fingerprint_id"`
	Kind             Kind   `json:"kind"`
	Algorithm        string `json:"algorithm,omitempty"`
	FingerprintValue string `json:"fingerprint_value"`
	MergeGroupID     string `json:"merge_group_id"`
}

// Assignment maps one input observation index to its final identity group.
type Assignment struct {
	Index        int        `json:"index"`
	AssetID      string     `json:"asset_id"`
	MergeGroupID string     `json:"merge_group_id"`
	Confidence   string     `json:"confidence"`
	Basis        []Evidence `json:"basis"`
	Reasons      []string   `json:"reasons"`
}

// Report contains the asset, fingerprint, merge-group and joined tables plus
// per-observation assignments.
type Report struct {
	AssetCount             int                        `json:"asset_count"`
	FingerprintCount       int                        `json:"fingerprint_count"`
	GroupCount             int                        `json:"group_count"`
	MergedGroupCount       int                        `json:"merged_group_count"`
	MergedAssetCount       int                        `json:"merged_asset_count"`
	Assets                 []Asset                    `json:"assets"`
	Fingerprints           []Fingerprint              `json:"fingerprints"`
	AssetFingerprints      []AssetFingerprint         `json:"asset_fingerprints"`
	Groups                 []MergeGroup               `json:"merge_groups"`
	AssetFingerprintGroups []AssetFingerprintGroupRow `json:"asset_fingerprint_groups"`
	Assignments            []Assignment               `json:"assignments"`
}
