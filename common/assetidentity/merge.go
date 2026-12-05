package assetidentity

import (
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
)

const (
	statusMerged     = "merged"
	statusStandalone = "standalone"

	confidenceHigh   = "high"
	confidenceMedium = "medium"
	confidenceNone   = "none"
)

// Merge builds the asset-fingerprint-merge-group tables for all observations
// in one deterministic pass.
func Merge(observations []Observation) *Report {
	builder := newBuilder(len(observations))
	for index := range observations {
		builder.add(observations[index])
	}
	return builder.build()
}

// Registry is a concurrency-safe collector for observations. Merge takes a
// snapshot and performs the single pre-output identity merge.
type Registry struct {
	mu           sync.Mutex
	observations []Observation
}

func NewRegistry() *Registry {
	return &Registry{}
}

// Add appends one observation. Concurrent Add calls are safe.
func (r *Registry) Add(observation Observation) {
	r.mu.Lock()
	r.observations = append(r.observations, observation)
	r.mu.Unlock()
}

// Len returns the number of collected observations.
func (r *Registry) Len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.observations)
}

// Merge merges a snapshot of all collected observations.
func (r *Registry) Merge() *Report {
	r.mu.Lock()
	observations := append([]Observation(nil), r.observations...)
	r.mu.Unlock()
	return Merge(observations)
}

type unionFind struct {
	parent []int
	size   []int
}

func newUnionFind(count int) *unionFind {
	parent := make([]int, count)
	size := make([]int, count)
	for index := range parent {
		parent[index] = index
		size[index] = 1
	}
	return &unionFind{parent: parent, size: size}
}

func (u *unionFind) find(index int) int {
	root := index
	for u.parent[root] != root {
		root = u.parent[root]
	}
	for u.parent[index] != index {
		next := u.parent[index]
		u.parent[index] = root
		index = next
	}
	return root
}

func (u *unionFind) union(left, right int) bool {
	leftRoot := u.find(left)
	rightRoot := u.find(right)
	if leftRoot == rightRoot {
		return false
	}
	if u.size[leftRoot] < u.size[rightRoot] {
		leftRoot, rightRoot = rightRoot, leftRoot
	}
	u.parent[rightRoot] = leftRoot
	u.size[leftRoot] += u.size[rightRoot]
	return true
}

type fingerprintKey struct {
	kind      Kind
	algorithm string
	value     string
}

type linkKey struct {
	assetID       string
	fingerprintID string
}

type basisKey struct {
	group       int
	kind        Kind
	algorithm   string
	fingerprint string
	detail      string
}

type edgeMatch struct {
	ownerIndex int
	sourceKey  string
	targetKey  string
}

type builder struct {
	observations          []Observation
	assets                []Asset
	assetIndexByID        map[string]int
	fingerprints          []Fingerprint
	fingerprintIndexByKey map[fingerprintKey]int
	fingerprintIndexByID  map[string]int
	links                 []AssetFingerprint
	linkSet               map[linkKey]struct{}
	keyOwner              map[fingerprintKey]int
	keyEvidence           map[fingerprintKey]Evidence
	matchedEvidence       map[fingerprintKey]Evidence
	endpointFirst         map[string]int
	endpointExtra         map[string][]int
	edges                 []edgeMatch
	dsu                   *unionFind
	usedAssetIDs          map[string]struct{}
	basisSeen             map[basisKey]struct{}
	reasonCache           map[string]string
}

func newBuilder(capacity int) *builder {
	return &builder{
		observations:          make([]Observation, 0, capacity),
		assets:                make([]Asset, 0, capacity),
		assetIndexByID:        make(map[string]int, capacity),
		fingerprints:          make([]Fingerprint, 0, capacity*2),
		fingerprintIndexByKey: make(map[fingerprintKey]int, capacity*2),
		fingerprintIndexByID:  make(map[string]int, capacity*2),
		links:                 make([]AssetFingerprint, 0, capacity*2),
		linkSet:               make(map[linkKey]struct{}, capacity*2),
		keyOwner:              make(map[fingerprintKey]int, capacity*2),
		keyEvidence:           make(map[fingerprintKey]Evidence, capacity*2),
		matchedEvidence:       make(map[fingerprintKey]Evidence, capacity*2),
		endpointFirst:         make(map[string]int, capacity*2),
		endpointExtra:         make(map[string][]int),
		edges:                 make([]edgeMatch, 0),
		dsu:                   newUnionFind(capacity),
		usedAssetIDs:          make(map[string]struct{}, capacity),
		basisSeen:             make(map[basisKey]struct{}, capacity*2),
		reasonCache:           make(map[string]string),
	}
}

func (b *builder) add(observation Observation) {
	index := len(b.observations)
	b.observations = append(b.observations, observation)

	assetID := b.uniqueAssetID(observation.ID, index)
	endpointKeys := b.endpointKeys(observation)
	b.assets = append(b.assets, Asset{
		ID:             assetID,
		ObservationID:  observation.ID,
		URL:            strings.TrimSpace(observation.URL),
		Host:           strings.TrimSpace(observation.Host),
		Port:           strings.TrimSpace(observation.Port),
		Scheme:         normalizeLowerASCII(strings.TrimSpace(observation.Scheme)),
		EndpointKeys:   endpointKeys,
		FingerprintIDs: make([]string, 0, len(observation.Signals)),
	})
	b.assetIndexByID[assetID] = index

	for _, key := range endpointKeys {
		if _, exists := b.endpointFirst[key]; exists {
			b.endpointExtra[key] = append(b.endpointExtra[key], index)
		} else {
			b.endpointFirst[key] = index
		}
	}

	for _, signal := range observation.Signals {
		b.addSignal(index, signal)
	}
	b.edges = append(b.edges, b.extractEdges(index, observation.RedirectEdges)...)
}

func (b *builder) uniqueAssetID(requested string, index int) string {
	requested = strings.TrimSpace(requested)
	if requested == "" {
		requested = numberedID("asset-", index+1)
	}
	if _, exists := b.usedAssetIDs[requested]; !exists {
		b.usedAssetIDs[requested] = struct{}{}
		return requested
	}
	unique := requested + "#" + strconv.Itoa(index+1)
	b.usedAssetIDs[unique] = struct{}{}
	return unique
}

func (b *builder) endpointKeys(observation Observation) []string {
	keys := make([]string, 0, len(observation.Endpoints)+1)
	addEndpoint := func(raw string) {
		key := CanonicalEndpoint(raw)
		if key == "" {
			return
		}
		for _, existing := range keys {
			if existing == key {
				return
			}
		}
		keys = append(keys, key)
	}
	for _, raw := range observation.Endpoints {
		addEndpoint(raw)
	}
	if strings.TrimSpace(observation.URL) != "" {
		addEndpoint(observation.URL)
	}
	return keys
}

func (b *builder) addSignal(assetIndex int, signal Signal) {
	value := NormalizeSignalValue(signal.Kind, signal.Algorithm, signal.Value)
	if value == "" {
		return
	}
	kind := signal.Kind
	if kind == "" {
		kind = Kind(signal.Algorithm)
	}
	algorithm := normalizeAlgorithm(signal.Algorithm)
	key := fingerprintKey{kind: kind, algorithm: algorithm, value: value}
	if ownerIndex, exists := b.keyOwner[key]; exists {
		b.dsu.union(ownerIndex, assetIndex)
		if ownerIndex != assetIndex {
			if _, matched := b.matchedEvidence[key]; !matched {
				b.matchedEvidence[key] = b.keyEvidence[key]
			}
		}
	} else {
		b.keyOwner[key] = assetIndex
	}

	fingerprintIndex, exists := b.fingerprintIndexByKey[key]
	if !exists {
		strength := signal.Strength
		if strength == "" {
			strength = DefaultStrength(kind)
		}
		fingerprintID := numberedID("fingerprint-", len(b.fingerprints)+1)
		fingerprint := Fingerprint{
			ID:        fingerprintID,
			Kind:      kind,
			Algorithm: algorithm,
			Value:     value,
			Strength:  strength,
		}
		b.fingerprints = append(b.fingerprints, fingerprint)
		fingerprintIndex = len(b.fingerprints) - 1
		b.fingerprintIndexByKey[key] = fingerprintIndex
		b.fingerprintIndexByID[fingerprintID] = fingerprintIndex
		b.keyEvidence[key] = Evidence{
			Kind:        kind,
			Algorithm:   algorithm,
			Fingerprint: value,
			Strength:    strength,
			Reason:      b.reasonFor(kind, algorithm),
		}
	}

	fingerprintID := b.fingerprints[fingerprintIndex].ID
	link := linkKey{assetID: b.assets[assetIndex].ID, fingerprintID: fingerprintID}
	if _, linked := b.linkSet[link]; !linked {
		b.linkSet[link] = struct{}{}
		b.links = append(b.links, AssetFingerprint{
			AssetID:       link.assetID,
			FingerprintID: fingerprintID,
		})
		b.assets[assetIndex].FingerprintIDs = append(b.assets[assetIndex].FingerprintIDs, fingerprintID)
	}
}

func (b *builder) extractEdges(ownerIndex int, edges []RedirectEdge) []edgeMatch {
	matches := make([]edgeMatch, 0, len(edges))
	for _, edge := range edges {
		targetKey := CanonicalEndpoint(edge.Target)
		if targetKey == "" {
			continue
		}
		matches = append(matches, edgeMatch{
			ownerIndex: ownerIndex,
			sourceKey:  CanonicalEndpoint(edge.Source),
			targetKey:  targetKey,
		})
	}
	return matches
}

func (b *builder) build() *Report {
	for _, edge := range b.edges {
		for _, targetIndex := range b.endpointTargets(edge.targetKey) {
			if targetIndex != edge.ownerIndex {
				b.dsu.union(edge.ownerIndex, targetIndex)
			}
		}
	}

	rootMembers := make(map[int][]int, len(b.assets))
	for index := range b.assets {
		root := b.dsu.find(index)
		rootMembers[root] = append(rootMembers[root], index)
	}
	components := make([][]int, 0, len(rootMembers))
	for _, members := range rootMembers {
		components = append(components, members)
	}
	sort.Slice(components, func(i, j int) bool {
		return components[i][0] < components[j][0]
	})

	groupIDByIndex := make([]string, len(b.assets))
	groupIndexByID := make(map[string]int, len(components))
	groups := make([]MergeGroup, 0, len(components))
	basisByGroup := make([][]Evidence, len(components))

	for groupIndex, members := range components {
		groupID := numberedID("merge-group-", groupIndex+1)
		assetIDs := make([]string, 0, len(members))
		for _, index := range members {
			groupIDByIndex[index] = groupID
			assetIDs = append(assetIDs, b.assets[index].ID)
			b.assets[index].MergeGroupID = groupID
		}
		status := statusStandalone
		confidence := confidenceNone
		if len(members) > 1 {
			status = statusMerged
			confidence = confidenceMedium
		}
		groups = append(groups, MergeGroup{
			ID:         groupID,
			AssetIDs:   assetIDs,
			AssetCount: len(assetIDs),
			Status:     status,
			Confidence: confidence,
		})
		groupIndexByID[groupID] = groupIndex
	}

	addBasis := func(groupIndex int, evidence Evidence) {
		dedupKey := basisKey{
			group:       groupIndex,
			kind:        evidence.Kind,
			algorithm:   evidence.Algorithm,
			fingerprint: evidence.Fingerprint,
			detail:      evidence.Detail,
		}
		if _, exists := b.basisSeen[dedupKey]; exists {
			return
		}
		b.basisSeen[dedupKey] = struct{}{}
		if basisByGroup[groupIndex] == nil {
			basisByGroup[groupIndex] = make([]Evidence, 0, 4)
		}
		basisByGroup[groupIndex] = append(basisByGroup[groupIndex], evidence)
		if evidence.Strength == Strong && groups[groupIndex].Status == statusMerged {
			groups[groupIndex].Confidence = confidenceHigh
		}
	}

	for key, evidence := range b.matchedEvidence {
		groupIndex := groupIndexByID[groupIDByIndex[b.keyOwner[key]]]
		addBasis(groupIndex, evidence)
	}
	for _, edge := range b.edges {
		for _, targetIndex := range b.endpointTargets(edge.targetKey) {
			if targetIndex == edge.ownerIndex {
				continue
			}
			groupIndex := groupIndexByID[groupIDByIndex[edge.ownerIndex]]
			detail := "redirect edge " + edge.sourceKey + " -> " + edge.targetKey
			addBasis(groupIndex, Evidence{
				Kind:        RedirectChain,
				Algorithm:   "redirect-edge",
				Fingerprint: edge.targetKey,
				Detail:      detail,
				Reason:      detail,
				Strength:    Strong,
			})
		}
	}

	for groupIndex := range groups {
		sortEvidence(basisByGroup[groupIndex])
		groups[groupIndex].Basis = basisByGroup[groupIndex]
	}

	joinedRows := make([]AssetFingerprintGroupRow, 0, len(b.links))
	for _, link := range b.links {
		fingerprintIndex, fingerprintOK := b.fingerprintIndexByID[link.FingerprintID]
		assetIndex, assetOK := b.assetIndexByID[link.AssetID]
		if !fingerprintOK || !assetOK {
			continue
		}
		fingerprint := b.fingerprints[fingerprintIndex]
		asset := b.assets[assetIndex]
		joinedRows = append(joinedRows, AssetFingerprintGroupRow{
			AssetID:          link.AssetID,
			FingerprintID:    link.FingerprintID,
			Kind:             fingerprint.Kind,
			Algorithm:        fingerprint.Algorithm,
			FingerprintValue: fingerprint.Value,
			MergeGroupID:     asset.MergeGroupID,
		})
	}

	assignments := make([]Assignment, len(b.assets))
	mergedGroupCount := 0
	mergedAssetCount := 0
	for _, group := range groups {
		if group.Status == statusMerged {
			mergedGroupCount++
			mergedAssetCount += group.AssetCount
		}
	}
	for index := range b.assets {
		groupIndex := groupIndexByID[b.assets[index].MergeGroupID]
		group := &groups[groupIndex]
		basis := group.Basis
		reasons := make([]string, len(basis))
		for basisIndex, evidence := range basis {
			reasons[basisIndex] = evidence.Reason
		}
		assignments[index] = Assignment{
			Index:        index,
			AssetID:      b.assets[index].ID,
			MergeGroupID: b.assets[index].MergeGroupID,
			Confidence:   group.Confidence,
			Basis:        basis,
			Reasons:      reasons,
		}
	}

	return &Report{
		AssetCount:             len(b.assets),
		FingerprintCount:       len(b.fingerprints),
		GroupCount:             len(groups),
		MergedGroupCount:       mergedGroupCount,
		MergedAssetCount:       mergedAssetCount,
		Assets:                 b.assets,
		Fingerprints:           b.fingerprints,
		AssetFingerprints:      b.links,
		Groups:                 groups,
		AssetFingerprintGroups: joinedRows,
		Assignments:            assignments,
	}
}

func (b *builder) endpointTargets(key string) []int {
	first, exists := b.endpointFirst[key]
	if !exists {
		return nil
	}
	targets := make([]int, 0, 1+len(b.endpointExtra[key]))
	targets = append(targets, first)
	targets = append(targets, b.endpointExtra[key]...)
	return targets
}

func sortEvidence(evidence []Evidence) {
	for index := 1; index < len(evidence); index++ {
		for current := index; current > 0 && evidenceLess(evidence[current], evidence[current-1]); current-- {
			evidence[current], evidence[current-1] = evidence[current-1], evidence[current]
		}
	}
}

func evidenceLess(left, right Evidence) bool {
	leftRank := strengthRank(left.Strength)
	rightRank := strengthRank(right.Strength)
	if leftRank != rightRank {
		return leftRank < rightRank
	}
	if left.Kind != right.Kind {
		return left.Kind < right.Kind
	}
	if left.Algorithm != right.Algorithm {
		return left.Algorithm < right.Algorithm
	}
	return left.Fingerprint < right.Fingerprint
}

func strengthRank(strength Strength) int {
	switch strength {
	case Strong:
		return 0
	case Corroborating:
		return 1
	default:
		return 2
	}
}

// DefaultStrength returns the conservative identity strength for a signal kind.
func DefaultStrength(kind Kind) Strength {
	if kind == Certificate {
		return Strong
	}
	return Corroborating
}

// NormalizeSignalValue canonicalizes fingerprint values while preserving
// opaque hashes and numeric MMH3 values.
func NormalizeSignalValue(kind Kind, algorithm, value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	algorithm = normalizeAlgorithm(algorithm)
	hashLike := kind == Certificate ||
		strings.Contains(algorithm, "md5") ||
		strings.Contains(algorithm, "sha1") ||
		strings.Contains(algorithm, "sha256") ||
		strings.Contains(algorithm, "sha512")
	if !hashLike {
		return normalizeLowerASCII(value)
	}
	if isCompactLowerHex(value) {
		return value
	}
	var builder strings.Builder
	builder.Grow(len(value))
	for _, char := range value {
		switch {
		case char >= '0' && char <= '9':
			builder.WriteRune(char)
		case char >= 'a' && char <= 'f':
			builder.WriteRune(char)
		case char >= 'A' && char <= 'F':
			builder.WriteRune(char - 'A' + 'a')
		}
	}
	return builder.String()
}

// CanonicalEndpoint normalizes an HTTP endpoint to scheme://host[:port] with
// default ports omitted. Non-default ports remain significant because they
// are the endpoint variants being related.
func CanonicalEndpoint(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	scheme := "http"
	authority := raw
	if separator := strings.Index(raw, "://"); separator >= 0 {
		scheme = normalizeLowerASCII(raw[:separator])
		if scheme == "" {
			scheme = "http"
		}
		authority = raw[separator+3:]
	} else if strings.HasPrefix(raw, "//") {
		authority = raw[2:]
	}
	if separator := strings.IndexAny(authority, "/?#"); separator >= 0 {
		authority = authority[:separator]
	}
	if at := strings.LastIndexByte(authority, '@'); at >= 0 {
		authority = authority[at+1:]
	}

	host := authority
	port := ""
	if strings.HasPrefix(authority, "[") {
		if closing := strings.IndexByte(authority, ']'); closing >= 0 {
			host = authority[1:closing]
			remainder := authority[closing+1:]
			if strings.HasPrefix(remainder, ":") {
				port = remainder[1:]
			}
		}
	} else if colon := strings.LastIndexByte(authority, ':'); colon >= 0 {
		host = authority[:colon]
		port = authority[colon+1:]
	}
	host = normalizeLowerASCII(host)
	if scheme == "" {
		scheme = "http"
	}
	if port == "" {
		switch scheme {
		case "https":
			port = "443"
		case "http":
			port = "80"
		}
	}
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		return scheme + "://" + host
	}
	if strings.Contains(host, ":") {
		return scheme + "://" + net.JoinHostPort(host, port)
	}
	return scheme + "://" + host + ":" + port
}

func numberedID(prefix string, number int) string {
	return prefix + strconv.Itoa(number)
}

func (b *builder) reasonFor(kind Kind, algorithm string) string {
	cacheKey := string(kind) + "\x00" + algorithm
	if reason, exists := b.reasonCache[cacheKey]; exists {
		return reason
	}
	reason := buildSignalReason(kind, algorithm)
	b.reasonCache[cacheKey] = reason
	return reason
}

func buildSignalReason(kind Kind, algorithm string) string {
	switch kind {
	case Certificate:
		return "matched certificate fingerprint (" + defaultAlgorithm(algorithm, "sha256") + ")"
	case Favicon:
		return "matched favicon hash (" + defaultAlgorithm(algorithm, "mmh3") + ")"
	case TLSFingerprint:
		return "matched TLS fingerprint (" + defaultAlgorithm(algorithm, "jarm") + ")"
	case RedirectChain:
		return "matched redirect chain identity"
	default:
		return "matched " + string(kind) + " fingerprint" + algorithmSuffix(algorithm)
	}
}

func defaultAlgorithm(algorithm, fallback string) string {
	if algorithm == "" {
		return fallback
	}
	return algorithm
}

func algorithmSuffix(algorithm string) string {
	if algorithm == "" {
		return ""
	}
	return " (" + algorithm + ")"
}

func normalizeAlgorithm(value string) string {
	value = strings.TrimSpace(value)
	return normalizeLowerASCII(value)
}

func normalizeLowerASCII(value string) string {
	if !containsUpperASCII(value) {
		return value
	}
	return strings.ToLower(value)
}

func containsUpperASCII(value string) bool {
	for index := 0; index < len(value); index++ {
		char := value[index]
		if char >= 'A' && char <= 'Z' {
			return true
		}
	}
	return false
}

func isCompactLowerHex(value string) bool {
	if value == "" {
		return false
	}
	for index := 0; index < len(value); index++ {
		char := value[index]
		if !(char >= '0' && char <= '9') && !(char >= 'a' && char <= 'f') {
			return false
		}
	}
	return true
}
