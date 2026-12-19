package share

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	backupVersionV1                 = 1
	backupVersionV2                 = 2
	maxBackupBytes                  = 8 * 1024 * 1024
	maxBackupEnvelopeBytes          = 12 * 1024 * 1024
	backupAAD                       = "elarni.backup.v1"
	backupAADV2                     = "elarni.backup.v2"
	maxBackupSources                = 1024
	maxBackupRoutes                 = 256
	maxBackupNodes                  = 4096
	maxBackupPolicyGroups           = 128
	maxBackupPolicyGroupMembers     = 64
	maxBackupPolicyTotalMemberships = 1024
	maxBackupPolicyGroupNameBytes   = 128
	maxBackupPolicyRules            = 128
	maxBackupPolicyMatchers         = 100_000
	maxBackupPolicyMatcherBytes     = 512
	maxBackupManagedSources         = 125
)

var (
	ErrInvalidBackup         = errors.New("invalid_backup")
	ErrInvalidBackupPassword = errors.New("invalid_backup_password")

	// Whole hours from 1 to 168, without a leading zero.
	validRefreshHours = regexp.MustCompile(`^([1-9]|[1-9][0-9]|1[0-5][0-9]|16[0-8])$`)
	validBackupIDRe   = regexp.MustCompile(`^[a-zA-Z0-9-]{1,128}$`)
	validRouteOrders  = map[string]bool{
		"block-proxy-direct": true, "block-direct-proxy": true,
		"proxy-block-direct": true, "proxy-direct-block": true,
		"direct-block-proxy": true, "direct-proxy-block": true,
	}
)

// Portable user configuration only. OS credentials, source approvals, runtime
// state and downloaded routing assets are never part of this format.
type CatalogBackup struct {
	Version        int                  `json:"version"`
	Subscriptions  []BackupSubscription `json:"subscriptions"`
	Routes         []BackupRoute        `json:"routes"`
	Assignments    map[string]string    `json:"assignments"`
	SelectedNodeID string               `json:"selectedNodeId,omitempty"`
}

type BackupSubscription struct {
	ID            string            `json:"id"`
	Name          string            `json:"name"`
	URL           string            `json:"url,omitempty"`
	ShareLink     string            `json:"shareLink,omitempty"`
	Nodes         []BackupNode      `json:"nodes"`
	FallbackHosts []string          `json:"fallbackHosts,omitempty"`
	FetchOptions  map[string]string `json:"fetchOptions,omitempty"`
	ManualRouting bool              `json:"manualRouting,omitempty"`
	// Servers the user hid; a provider refresh keeps them hidden.
	HiddenNodes []BackupNode `json:"hiddenNodes,omitempty"`
}

type BackupNode struct {
	ID             string            `json:"id"`
	Name           string            `json:"name"`
	Format         string            `json:"format"`
	Config         map[string]any    `json:"config"`
	GroupOverrides map[string]string `json:"groupOverrides,omitempty"`
	IPPreference   string            `json:"ipPreference,omitempty"`
	// Set when the user renamed the server: Name is the user's, this the provider's.
	ProviderName string `json:"providerName,omitempty"`
	Favorite     bool   `json:"favorite,omitempty"`
}

type BackupRoute struct {
	ID                     string         `json:"id"`
	Profile                map[string]any `json:"profile"`
	ProviderProfile        map[string]any `json:"providerProfile,omitempty"`
	ProviderSubscriptionID string         `json:"providerSubscriptionId,omitempty"`
	Enabled                bool           `json:"enabled"`
	Edited                 bool           `json:"edited"`
}

func ValidateCatalogBackup(data json.RawMessage) (*CatalogBackup, error) {
	return validateCatalogBackupV1(data, BackupOptions{})
}

func validateCatalogBackupV1(data json.RawMessage, opts BackupOptions) (*CatalogBackup, error) {
	if err := opts.validate(); err != nil {
		return nil, err
	}
	var backup CatalogBackup
	if len(data) > maxBackupBytes || json.Unmarshal(data, &backup) != nil || backup.Version != backupVersionV1 ||
		len(backup.Subscriptions) > maxBackupSources || len(backup.Routes) > maxBackupRoutes {
		return nil, ErrInvalidBackup
	}
	ids, nodes, routes, selectable := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	for i := range backup.Subscriptions {
		s := &backup.Subscriptions[i]
		if !validBackupIDRe.MatchString(s.ID) || ids[s.ID] || len(s.Name) > 1024 ||
			len(s.Nodes)+len(s.HiddenNodes) > maxBackupNodes || validateBackupSubMeta(s) != nil {
			return nil, ErrInvalidBackup
		}
		ids[s.ID] = true
		for j := range s.Nodes {
			if err := validBackupNodeWithOptions(&s.Nodes[j], nodes, opts, false); err != nil {
				return nil, err
			}
			selectable[s.Nodes[j].ID] = s.Nodes[j].Format == "xrayProfile"
		}
		for j := range s.HiddenNodes {
			if err := validBackupNodeWithOptions(&s.HiddenNodes[j], nodes, opts, false); err != nil {
				return nil, err
			}
		}
	}
	for _, r := range backup.Routes {
		if !validBackupIDRe.MatchString(r.ID) || routes[r.ID] || r.Profile == nil ||
			r.ProviderSubscriptionID != "" && (!ids[r.ProviderSubscriptionID] || r.ProviderProfile == nil) {
			return nil, ErrInvalidBackup
		}
		routes[r.ID] = true
	}
	for src, dst := range backup.Assignments {
		if !ids[src] || !routes[dst] {
			return nil, ErrInvalidBackup
		}
	}
	if backup.SelectedNodeID != "" && !selectable[backup.SelectedNodeID] {
		return nil, ErrInvalidBackup
	}
	if backup.Subscriptions == nil {
		backup.Subscriptions = []BackupSubscription{}
	}
	if backup.Routes == nil {
		backup.Routes = []BackupRoute{}
	}
	if backup.Assignments == nil {
		backup.Assignments = map[string]string{}
	}
	return &backup, nil
}

func validateBackupSubMeta(s *BackupSubscription) error {
	if s.URL != "" {
		if _, err := feedTarget(s.URL); err != nil {
			return ErrInvalidBackup
		}
	}
	if s.ShareLink != "" {
		if input, err := NormalizeClientInput(s.ShareLink); err != nil || input.Text != s.URL {
			return ErrInvalidBackup
		}
	}
	options := SubscriptionFetchRequest{URL: s.URL, FallbackHosts: s.FallbackHosts}
	for k, v := range s.FetchOptions {
		switch k {
		case "userAgent":
			options.UserAgent = v
		case "connectAddress":
			options.ConnectAddress = v
		case "httpHost":
			options.HTTPHost = v
		case "fragmentLength":
			options.FragmentLength = v
		case "fragmentInterval":
			options.FragmentInterval = v
		case "refreshHours":
			if !validRefreshHours.MatchString(v) {
				return ErrInvalidBackup
			}
		default:
			return ErrInvalidBackup
		}
	}
	if options.ValidateOptions() != nil {
		return ErrInvalidBackup
	}
	return nil
}

// Checks one server and normalizes its profile in place; seen collects every server ID.
func validBackupNodeWithOptions(node *BackupNode, seen map[string]bool, opts BackupOptions, strictV2 bool) error {
	if node.IPPreference != "" && (node.Format != "xrayProfile" ||
		(node.IPPreference != "automatic" && node.IPPreference != "ipv4" && node.IPPreference != "ipv6")) {
		return ErrInvalidBackup
	}
	if !validBackupIDRe.MatchString(node.ID) || seen[node.ID] || len(seen) >= maxBackupNodes ||
		len(node.Name) > 1024 || len(node.ProviderName) > 1024 || node.Config == nil || len(node.GroupOverrides) > 256 {
		return ErrInvalidBackup
	}
	seen[node.ID] = true
	var content string
	switch node.Format {
	case "xrayProfile":
		encoded, err := json.Marshal(node.Config)
		if err != nil {
			return ErrInvalidBackup
		}
		content = string(encoded)
	case "telegram":
		u, ok := node.Config["url"].(string)
		if (strictV2 && len(node.Config) != 1) || !ok || !strings.HasPrefix(u, "tg://proxy?") {
			return ErrInvalidBackup
		}
		content = u
	default:
		return ErrInvalidBackup
	}
	imported, err := ImportClientProfilesWithOptions(content, ClientImportOptions{PolicyGroupImportVersion: opts.PolicyGroupImportVersion})
	if err != nil {
		if errors.Is(err, ErrInvalidElarniGroups) || errors.Is(err, ErrUnsupportedPolicyGroupImport) {
			return err
		}
		return ErrInvalidBackup
	}
	if len(imported.Profiles) != 1 || imported.Profiles[0].Format != node.Format {
		return ErrInvalidBackup
	}
	if node.Format == "xrayProfile" {
		val, err := DecodeStrictJSONNumbers(imported.Profiles[0].Config)
		cfg, ok := val.(map[string]any)
		if err != nil || !ok {
			return ErrInvalidBackup
		}
		if strictV2 {
			cfg, err = validateAndProjectXrayConfig(cfg)
			if err != nil {
				return ErrInvalidBackup
			}
		}
		node.Config = cfg
	} else if strictV2 {
		node.Config = map[string]any{"url": imported.Profiles[0].URL}
	}
	for group, choice := range node.GroupOverrides {
		if len(group) > 1024 || len(choice) > 1024 {
			return ErrInvalidBackup
		}
	}
	return nil
}

type backupEnvelope struct {
	Format  string `json:"format"`
	Version int    `json:"version"`
	Salt    []byte `json:"salt"`
	Nonce   []byte `json:"nonce"`
	Data    []byte `json:"data"`
}

func backupCipher(password string, salt []byte) (cipher.AEAD, error) {
	if !utf8.ValidString(password) || utf8.RuneCountInString(password) < 12 || len(password) > 1024 || len(salt) != 16 {
		return nil, ErrInvalidBackupPassword
	}
	key, err := pbkdf2.Key(sha256.New, password, salt, 600000, 32)
	if err != nil {
		return nil, errors.New("backup_failed")
	}
	block, err := aes.NewCipher(key)
	clear(key)
	if err != nil {
		return nil, errors.New("backup_failed")
	}
	return cipher.NewGCM(block)
}

func backupAADForVersion(version int) ([]byte, error) {
	switch version {
	case backupVersionV1:
		return []byte(backupAAD), nil
	case backupVersionV2:
		return []byte(backupAADV2), nil
	default:
		return nil, ErrInvalidBackup
	}
}

func sealBackupBytes(plain []byte, password string, version int) (string, error) {
	aad, err := backupAADForVersion(version)
	if err != nil || len(plain) == 0 || len(plain) > maxBackupBytes {
		return "", ErrInvalidBackup
	}
	env := backupEnvelope{Format: "elarni-backup", Version: version, Salt: make([]byte, 16)}
	if _, err := rand.Read(env.Salt); err != nil {
		return "", errors.New("backup_failed")
	}
	aead, err := backupCipher(password, env.Salt)
	if err != nil {
		return "", err
	}
	env.Nonce = make([]byte, aead.NonceSize())
	if _, err := rand.Read(env.Nonce); err != nil {
		return "", errors.New("backup_failed")
	}
	env.Data = aead.Seal(nil, env.Nonce, plain, aad)
	text, err := json.Marshal(env)
	return string(text), err
}

func openAuthenticatedBackupEnvelope(text, password string, expectedVersion int) (int, []byte, error) {
	if len(text) == 0 || len(text) > maxBackupEnvelopeBytes {
		return 0, nil, ErrInvalidBackup
	}
	raw, err := DecodeStrictJSONNumbers([]byte(text))
	obj, ok := raw.(map[string]any)
	if err != nil || !ok || len(obj) != 5 || !checkObj(obj, envelopeSpec, nil) {
		return 0, nil, ErrInvalidBackup
	}
	ver, okV := parseStrictJSONInt(obj["version"])
	if !okV || obj["format"] != "elarni-backup" || (ver != backupVersionV1 && ver != backupVersionV2) ||
		(expectedVersion != 0 && ver != expectedVersion) {
		return 0, nil, ErrInvalidBackup
	}
	salt, errS := base64.StdEncoding.Strict().DecodeString(obj["salt"].(string))
	nonce, errN := base64.StdEncoding.Strict().DecodeString(obj["nonce"].(string))
	data, errD := base64.StdEncoding.Strict().DecodeString(obj["data"].(string))
	if errS != nil || errN != nil || errD != nil || len(salt) != 16 || len(nonce) != 12 || len(data) < 16 || len(data) > maxBackupBytes+16 {
		return 0, nil, ErrInvalidBackup
	}
	aad, _ := backupAADForVersion(ver)
	aead, err := backupCipher(password, salt)
	if err != nil {
		return 0, nil, err
	}
	plain, err := aead.Open(nil, nonce, data, aad)
	if err != nil || len(plain) == 0 || len(plain) > maxBackupBytes {
		return 0, nil, ErrInvalidBackup
	}
	return ver, plain, nil
}

func SealCatalogBackup(catalog json.RawMessage, password string) (string, error) {
	if len(catalog) == 0 || len(catalog) > maxBackupBytes || !json.Valid(catalog) {
		return "", ErrInvalidBackup
	}
	if _, err := ValidateCatalogBackup(catalog); err != nil {
		return "", err
	}
	return sealBackupBytes(catalog, password, backupVersionV1)
}

func OpenCatalogBackup(text, password string) (json.RawMessage, error) {
	_, plain, err := openAuthenticatedBackupEnvelope(text, password, backupVersionV1)
	if err != nil || !json.Valid(plain) {
		if err != nil {
			return nil, err
		}
		return nil, ErrInvalidBackup
	}
	return json.RawMessage(plain), nil
}

// ---------------------------------------------------------------------------
// Encrypted Backup v2 (PER_RULE_ROUTING_PLAN §3.4, §3.7 F7, PR 26)
// ---------------------------------------------------------------------------

// BackupOptions carries trusted host-level capabilities; never read from backup contents.
type BackupOptions struct {
	PolicyGroupImportVersion int
}

func (o BackupOptions) validate() error {
	if o.PolicyGroupImportVersion != PolicyGroupImportDisabled && o.PolicyGroupImportVersion != PolicyGroupImportV1 {
		return fmt.Errorf("%w: %d", ErrUnsupportedPolicyGroupImport, o.PolicyGroupImportVersion)
	}
	return nil
}

type CatalogBackupV2 struct {
	Version        int                  `json:"version"`
	Subscriptions  []BackupSubscription `json:"subscriptions"`
	Routes         []BackupRouteV2      `json:"routes"`
	Assignments    map[string]string    `json:"assignments"`
	SelectedNodeID string               `json:"selectedNodeId,omitempty"`
	PolicyGroups   []BackupPolicyGroup  `json:"policyGroups"`
}

type BackupRouteV2 struct {
	ID                     string               `json:"id"`
	Profile                map[string]any       `json:"profile"`
	ProviderProfile        map[string]any       `json:"providerProfile,omitempty"`
	ProviderSubscriptionID string               `json:"providerSubscriptionId,omitempty"`
	Enabled                bool                 `json:"enabled"`
	Edited                 bool                 `json:"edited"`
	Policy                 *BackupRoutingPolicy `json:"policy,omitempty"`
}

type BackupServerRef struct {
	SubscriptionID string `json:"subscriptionId"`
	NodeID         string `json:"nodeId"`
}

type BackupPolicyGroupMember struct {
	ID     string          `json:"id"`
	Server BackupServerRef `json:"server"`
}

type BackupPolicyGroup struct {
	ID               string                    `json:"id"`
	Name             string                    `json:"name"`
	Strategy         string                    `json:"strategy"`
	Members          []BackupPolicyGroupMember `json:"members"`
	SelectedMemberID string                    `json:"selectedMemberId,omitempty"`
	BlockedReason    string                    `json:"blockedReason,omitempty"`
}

type BackupPolicyTarget struct {
	Kind    string           `json:"kind"`
	Server  *BackupServerRef `json:"server,omitempty"`
	GroupID string           `json:"groupId,omitempty"`
	Reason  string           `json:"reason,omitempty"`
}

type BackupPolicyRule struct {
	Kind     string              `json:"kind"`
	Action   string              `json:"action,omitempty"`
	ID       string              `json:"id,omitempty"`
	Domains  []string            `json:"domains,omitempty"`
	IPs      []string            `json:"ips,omitempty"`
	SourceID string              `json:"sourceId,omitempty"`
	Target   *BackupPolicyTarget `json:"target,omitempty"`
}

func marshalCompactNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	b := buf.Bytes()
	if len(b) > 0 && b[len(b)-1] == '\n' {
		b = b[:len(b)-1]
	}
	return b, nil
}

// MarshalCatalogBackupV2 encodes a validated v2 catalog as canonical compact JSON without HTML escaping.
func MarshalCatalogBackupV2(backup *CatalogBackupV2) ([]byte, error) {
	if backup == nil {
		return nil, ErrInvalidBackup
	}
	return marshalCompactNoEscape(backup)
}

func (r BackupPolicyRule) MarshalJSON() ([]byte, error) {
	switch r.Kind {
	case "builtin":
		return marshalCompactNoEscape(struct {
			Kind   string `json:"kind"`
			Action string `json:"action"`
		}{"builtin", r.Action})
	case "custom":
		d, ip := nonNilSlice(r.Domains), nonNilSlice(r.IPs)
		return marshalCompactNoEscape(struct {
			Kind    string              `json:"kind"`
			ID      string              `json:"id"`
			Domains []string            `json:"domains"`
			IPs     []string            `json:"ips"`
			Target  *BackupPolicyTarget `json:"target"`
		}{"custom", r.ID, d, ip, r.Target})
	case "managed":
		return marshalCompactNoEscape(struct {
			Kind     string              `json:"kind"`
			SourceID string              `json:"sourceId"`
			Target   *BackupPolicyTarget `json:"target"`
		}{"managed", r.SourceID, r.Target})
	default:
		return nil, ErrInvalidBackup
	}
}

func nonNilSlice[T any](in []T) []T {
	if in == nil {
		return []T{}
	}
	return in
}

type BackupRoutingPolicy struct {
	Version int                `json:"version"`
	Rules   []BackupPolicyRule `json:"rules"`
}

type BackupExclusionCounts struct {
	TotalExcludedSources          int  `json:"totalExcludedSources"`
	SharingDisabledSources        int  `json:"sharingDisabledSources"`
	SharingRefreshRequiredSources int  `json:"sharingRefreshRequiredSources"`
	UnconfirmedSources            int  `json:"unconfirmedSources"`
	ExcludedNodes                 int  `json:"excludedNodes"`
	ExcludedHiddenNodes           int  `json:"excludedHiddenNodes"`
	ExcludedRoutes                int  `json:"excludedRoutes"`
	ExcludedAssignments           int  `json:"excludedAssignments"`
	UnavailableTargets            int  `json:"unavailableTargets"`
	RemovedGroupMembers           int  `json:"removedGroupMembers"`
	BlockedManualGroups           int  `json:"blockedManualGroups"`
	RetainedEmptyGroups           int  `json:"retainedEmptyGroups"`
	DroppedEmptyGroups            int  `json:"droppedEmptyGroups"`
	ClearedSelection              bool `json:"clearedSelection"`
}

type SanitizedCatalogBackupV2 struct {
	Catalog  *CatalogBackupV2      `json:"catalog"`
	Excluded BackupExclusionCounts `json:"excluded"`
}

type SealedCatalogBackupV2 struct {
	Version  int                    `json:"version"`
	Text     string                 `json:"text"`
	Excluded *BackupExclusionCounts `json:"excluded,omitempty"`
}

type BackupRepairSummary struct {
	UnavailableTargets  int `json:"unavailableTargets"`
	BlockedManualGroups int `json:"blockedManualGroups"`
	EmptyGroups         int `json:"emptyGroups"`
}

type BackupServerRemap struct {
	From BackupServerRef `json:"from"`
	To   BackupServerRef `json:"to"`
}

type BackupIDRemap struct {
	Subscriptions map[string]string            `json:"subscriptions"`
	Nodes         map[string]string            `json:"nodes"`
	Routes        map[string]string            `json:"routes"`
	PolicyGroups  map[string]string            `json:"policyGroups"`
	GroupMembers  map[string]map[string]string `json:"groupMembers"`
	Rules         map[string]map[string]string `json:"rules"`
	ServerRemaps  []BackupServerRemap          `json:"serverRemaps"`
}

type RestoredCatalogBackupV2 struct {
	Catalog *CatalogBackupV2    `json:"catalog"`
	Remap   BackupIDRemap       `json:"remap"`
	Repair  BackupRepairSummary `json:"repair"`
}

type OpenedCatalogBackup struct {
	Version int
	V1      *CatalogBackup
	V2      *CatalogBackupV2
	RawV1   json.RawMessage
}

type backupExportNode struct {
	BackupNode
	HideURL bool `json:"hideURL,omitempty"`
}

type backupExportSub struct {
	ID            string             `json:"id"`
	Name          string             `json:"name"`
	URL           string             `json:"url,omitempty"`
	ShareLink     string             `json:"shareLink,omitempty"`
	Nodes         []backupExportNode `json:"nodes"`
	FallbackHosts []string           `json:"fallbackHosts,omitempty"`
	FetchOptions  map[string]string  `json:"fetchOptions,omitempty"`
	ManualRouting bool               `json:"manualRouting,omitempty"`
	HiddenNodes   []backupExportNode `json:"hiddenNodes,omitempty"`
	HideURL       bool               `json:"hideURL,omitempty"`
	SharingStatus string             `json:"sharingStatus,omitempty"`
	Confirmed     *bool              `json:"confirmed,omitempty"`
}

type backupExportRoute struct {
	BackupRouteV2
	HideURL                    bool     `json:"hideURL,omitempty"`
	DerivedFromSubscriptionIDs []string `json:"derivedFromSubscriptionIds,omitempty"`
}

type backupExportDoc struct {
	Version        int                 `json:"version"`
	Subscriptions  []backupExportSub   `json:"subscriptions"`
	Routes         []backupExportRoute `json:"routes"`
	Assignments    map[string]string   `json:"assignments"`
	SelectedNodeID string              `json:"selectedNodeId,omitempty"`
	PolicyGroups   []BackupPolicyGroup `json:"policyGroups"`
}

func decodeClosedJSON[T any](data json.RawMessage, allowExport bool) (*T, error) {
	if len(data) == 0 || len(data) > maxBackupBytes {
		return nil, ErrInvalidBackup
	}
	raw, err := DecodeStrictJSONNumbers(data)
	if err != nil || !checkBackupV2Schema(raw, allowExport) {
		return nil, ErrInvalidBackup
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var out T
	if dec.Decode(&out) != nil {
		return nil, ErrInvalidBackup
	}
	return &out, nil
}

func ValidateCatalogBackupV2(data json.RawMessage, opts BackupOptions) (*CatalogBackupV2, error) {
	if err := opts.validate(); err != nil {
		return nil, err
	}
	backup, err := decodeClosedJSON[CatalogBackupV2](data, false)
	if err != nil {
		return nil, err
	}
	if err := validateNormalizedCatalogBackupV2(backup, opts); err != nil {
		return nil, err
	}
	return backup, nil
}

func SanitizeCatalogBackupV2(data json.RawMessage, opts BackupOptions) (*SanitizedCatalogBackupV2, error) {
	if err := opts.validate(); err != nil {
		return nil, err
	}
	doc, err := decodeClosedJSON[backupExportDoc](data, true)
	if err != nil {
		return nil, err
	}
	return sanitizeBackupExportV2(doc, opts)
}

func sealNormalizedCatalogBackupV2(normalized *CatalogBackupV2, password string) (string, error) {
	if normalized == nil {
		return "", ErrInvalidBackup
	}
	plain, err := marshalCompactNoEscape(normalized)
	if err != nil {
		return "", errors.New("backup_failed")
	}
	return sealBackupBytes(plain, password, backupVersionV2)
}

// SealCatalogBackupV2 always enforces source eligibility sanitization before sealing the normalized v2 DTO.
func SealCatalogBackupV2(data json.RawMessage, password string, opts BackupOptions) (*SealedCatalogBackupV2, error) {
	return ExportCatalogBackupV2(data, password, opts)
}

func ExportCatalogBackupV2(data json.RawMessage, password string, opts BackupOptions) (*SealedCatalogBackupV2, error) {
	sanitized, err := SanitizeCatalogBackupV2(data, opts)
	if err != nil {
		return nil, err
	}
	text, err := sealNormalizedCatalogBackupV2(sanitized.Catalog, password)
	if err != nil {
		return nil, err
	}
	excluded := sanitized.Excluded
	return &SealedCatalogBackupV2{Version: backupVersionV2, Text: text, Excluded: &excluded}, nil
}

func OpenCatalogBackupV2(text, password string, opts BackupOptions) (*CatalogBackupV2, error) {
	if err := opts.validate(); err != nil {
		return nil, err
	}
	_, plain, err := openAuthenticatedBackupEnvelope(text, password, backupVersionV2)
	if err != nil {
		return nil, err
	}
	return ValidateCatalogBackupV2(plain, opts)
}

func OpenCatalogBackupAny(text, password string, opts BackupOptions) (*OpenedCatalogBackup, error) {
	if err := opts.validate(); err != nil {
		return nil, err
	}
	ver, plain, err := openAuthenticatedBackupEnvelope(text, password, 0)
	if err != nil {
		return nil, err
	}
	if ver == backupVersionV1 {
		v1, err := validateCatalogBackupV1(plain, opts)
		if err != nil {
			return nil, err
		}
		return &OpenedCatalogBackup{Version: backupVersionV1, V1: v1, RawV1: json.RawMessage(plain)}, nil
	}
	v2, err := ValidateCatalogBackupV2(plain, opts)
	if err != nil {
		return nil, err
	}
	return &OpenedCatalogBackup{Version: backupVersionV2, V2: v2}, nil
}

func RemapCatalogBackupV2(backup *CatalogBackupV2, opts BackupOptions, allocID func() (string, error)) (*RestoredCatalogBackupV2, error) {
	if backup == nil {
		return nil, ErrInvalidBackup
	}
	encoded, err := marshalCompactNoEscape(backup)
	if err != nil {
		return nil, ErrInvalidBackup
	}
	out, err := ValidateCatalogBackupV2(encoded, opts)
	if err != nil {
		return nil, err
	}
	if allocID == nil {
		allocID = randomBackupID
	}
	forbidden, allocated := map[string]bool{}, map[string]bool{}
	for _, s := range out.Subscriptions {
		forbidden[s.ID] = true
		for _, n := range s.Nodes {
			forbidden[n.ID] = true
		}
		for _, n := range s.HiddenNodes {
			forbidden[n.ID] = true
		}
	}
	for _, r := range out.Routes {
		forbidden[r.ID] = true
		if r.Policy != nil {
			for _, rule := range r.Policy.Rules {
				if rule.Kind == "custom" {
					forbidden[rule.ID] = true
				}
			}
		}
	}
	for _, g := range out.PolicyGroups {
		forbidden[g.ID] = true
		for _, m := range g.Members {
			forbidden[m.ID] = true
		}
	}
	nextFresh := func() (string, error) {
		for range 16 {
			id, err := allocID()
			if err != nil {
				return "", err
			}
			if validBackupIDRe.MatchString(id) && !forbidden[id] && !allocated[id] {
				allocated[id] = true
				return id, nil
			}
		}
		return "", ErrInvalidBackup
	}

	// Pass 1: allocate fresh disjoint IDs.
	remap := BackupIDRemap{
		Subscriptions: map[string]string{}, Nodes: map[string]string{}, Routes: map[string]string{},
		PolicyGroups: map[string]string{}, GroupMembers: map[string]map[string]string{},
		Rules: map[string]map[string]string{}, ServerRemaps: []BackupServerRemap{},
	}
	for _, s := range out.Subscriptions {
		if remap.Subscriptions[s.ID], err = nextFresh(); err != nil {
			return nil, err
		}
		for _, n := range s.Nodes {
			if remap.Nodes[n.ID], err = nextFresh(); err != nil {
				return nil, err
			}
			remap.ServerRemaps = append(remap.ServerRemaps, BackupServerRemap{BackupServerRef{s.ID, n.ID}, BackupServerRef{remap.Subscriptions[s.ID], remap.Nodes[n.ID]}})
		}
		for _, n := range s.HiddenNodes {
			if remap.Nodes[n.ID], err = nextFresh(); err != nil {
				return nil, err
			}
		}
	}
	for _, r := range out.Routes {
		if remap.Routes[r.ID], err = nextFresh(); err != nil {
			return nil, err
		}
		if r.Policy != nil {
			rm := map[string]string{}
			for _, rule := range r.Policy.Rules {
				if rule.Kind == "custom" {
					if rm[rule.ID], err = nextFresh(); err != nil {
						return nil, err
					}
				}
			}
			if len(rm) > 0 {
				remap.Rules[r.ID] = rm
			}
		}
	}
	for _, g := range out.PolicyGroups {
		if remap.PolicyGroups[g.ID], err = nextFresh(); err != nil {
			return nil, err
		}
		mm := map[string]string{}
		for _, m := range g.Members {
			if mm[m.ID], err = nextFresh(); err != nil {
				return nil, err
			}
		}
		remap.GroupMembers[g.ID] = mm
	}

	// Pass 2: rewrite all entities and references strictly from Pass-1 maps.
	var repair BackupRepairSummary
	out.SelectedNodeID = remap.Nodes[out.SelectedNodeID]
	for i := range out.Subscriptions {
		s := &out.Subscriptions[i]
		s.ID = remap.Subscriptions[s.ID]
		for j := range s.Nodes {
			s.Nodes[j].ID = remap.Nodes[s.Nodes[j].ID]
		}
		for j := range s.HiddenNodes {
			s.HiddenNodes[j].ID = remap.Nodes[s.HiddenNodes[j].ID]
		}
	}
	for i := range out.PolicyGroups {
		g := &out.PolicyGroups[i]
		mm := remap.GroupMembers[g.ID]
		g.ID, g.SelectedMemberID = remap.PolicyGroups[g.ID], mm[g.SelectedMemberID]
		for j := range g.Members {
			g.Members[j].ID = mm[g.Members[j].ID]
			g.Members[j].Server = BackupServerRef{remap.Subscriptions[g.Members[j].Server.SubscriptionID], remap.Nodes[g.Members[j].Server.NodeID]}
		}
		if len(g.Members) == 0 {
			repair.EmptyGroups++
		}
		if g.Strategy == "select" && g.SelectedMemberID == "" {
			repair.BlockedManualGroups++
		}
	}
	for i := range out.Routes {
		r := &out.Routes[i]
		oldID := r.ID
		r.ID = remap.Routes[oldID]
		if r.ProviderSubscriptionID != "" {
			r.ProviderSubscriptionID = remap.Subscriptions[r.ProviderSubscriptionID]
		}
		if r.Policy != nil {
			for j := range r.Policy.Rules {
				rule := &r.Policy.Rules[j]
				if rule.Kind == "custom" {
					rule.ID = remap.Rules[oldID][rule.ID]
				}
				if rule.Target != nil {
					switch rule.Target.Kind {
					case "server":
						rule.Target.Server = &BackupServerRef{remap.Subscriptions[rule.Target.Server.SubscriptionID], remap.Nodes[rule.Target.Server.NodeID]}
					case "group":
						rule.Target.GroupID = remap.PolicyGroups[rule.Target.GroupID]
					case "unavailable":
						repair.UnavailableTargets++
					}
				}
			}
		}
	}
	newAssign := make(map[string]string, len(out.Assignments))
	for sub, route := range out.Assignments {
		newAssign[remap.Subscriptions[sub]] = remap.Routes[route]
	}
	out.Assignments = newAssign
	if err := validateNormalizedCatalogBackupV2(out, opts); err != nil {
		return nil, err
	}
	return &RestoredCatalogBackupV2{Catalog: out, Remap: remap, Repair: repair}, nil
}

func randomBackupID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", errors.New("backup_failed")
	}
	b[6], b[8] = (b[6]&0x0f)|0x40, (b[8]&0x3f)|0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// ---------------------------------------------------------------------------
// Table-driven closed-object schema validator (after DecodeStrictJSONNumbers)
// ---------------------------------------------------------------------------

type fieldSpec struct {
	req  bool
	kind byte // 's' string, 'S' non-empty string, 'b' bool, 'i' strict int, 'o' object, 'a' array, 'm' string map, 'l' string slice
	cap  int
}

var (
	envelopeSpec   = map[string]fieldSpec{"format": {true, 'S', 0}, "version": {true, 'i', 0}, "salt": {true, 'S', 0}, "nonce": {true, 'S', 0}, "data": {true, 'S', 0}}
	backupV2Spec   = map[string]fieldSpec{"version": {true, 'i', 0}, "subscriptions": {false, 'a', maxBackupSources}, "routes": {false, 'a', maxBackupRoutes}, "assignments": {false, 'm', maxBackupSources}, "selectedNodeId": {false, 'S', 0}, "policyGroups": {false, 'a', maxBackupPolicyGroups}}
	subSpec        = map[string]fieldSpec{"id": {true, 's', 0}, "name": {true, 's', 0}, "url": {false, 's', 0}, "shareLink": {false, 's', 0}, "nodes": {true, 'a', maxBackupNodes}, "fallbackHosts": {false, 'l', 0}, "fetchOptions": {false, 'm', 0}, "manualRouting": {false, 'b', 0}, "hiddenNodes": {false, 'a', maxBackupNodes}}
	subExportExtra = map[string]fieldSpec{"hideURL": {false, 'b', 0}, "sharingStatus": {false, 's', 0}, "confirmed": {false, 'b', 0}}
	nodeSpec       = map[string]fieldSpec{"id": {true, 's', 0}, "name": {true, 's', 0}, "format": {true, 's', 0}, "config": {true, 'o', 0}, "groupOverrides": {false, 'm', 256}, "ipPreference": {false, 's', 0}, "providerName": {false, 's', 0}, "favorite": {false, 'b', 0}}
	nodeExportExt  = map[string]fieldSpec{"hideURL": {false, 'b', 0}}
	routeSpec      = map[string]fieldSpec{"id": {true, 's', 0}, "profile": {true, 'o', 0}, "providerProfile": {false, 'o', 0}, "providerSubscriptionId": {false, 'S', 0}, "enabled": {true, 'b', 0}, "edited": {true, 'b', 0}, "policy": {false, 'o', 0}}
	routeExportExt = map[string]fieldSpec{"hideURL": {false, 'b', 0}, "derivedFromSubscriptionIds": {false, 'l', maxBackupSources}}
	serverSpec     = map[string]fieldSpec{"subscriptionId": {true, 's', 0}, "nodeId": {true, 's', 0}}
	groupSpec      = map[string]fieldSpec{"id": {true, 's', 0}, "name": {true, 's', 0}, "strategy": {true, 's', 0}, "members": {true, 'a', maxBackupPolicyGroupMembers}, "selectedMemberId": {false, 'S', 0}, "blockedReason": {false, 'S', 0}}
	memberSpec     = map[string]fieldSpec{"id": {true, 's', 0}, "server": {true, 'o', 0}}
	policySpec     = map[string]fieldSpec{"version": {true, 'i', 0}, "rules": {true, 'a', maxBackupPolicyRules}}
	customSpec     = map[string]fieldSpec{"kind": {true, 'S', 0}, "id": {true, 's', 0}, "domains": {false, 'l', maxBackupPolicyMatchers}, "ips": {false, 'l', maxBackupPolicyMatchers}, "target": {true, 'o', 0}}
)

func checkObj(raw any, base, extra map[string]fieldSpec) bool {
	obj, ok := raw.(map[string]any)
	if !ok {
		return false
	}
	for k, sp := range base {
		if sp.req {
			if _, ok := obj[k]; !ok {
				return false
			}
		}
	}
	for k, v := range obj {
		sp, ok := base[k]
		if !ok && extra != nil {
			sp, ok = extra[k]
		}
		if !ok {
			return false
		}
		switch sp.kind {
		case 's', 'S':
			if s, ok := v.(string); !ok || (sp.kind == 'S' && s == "") {
				return false
			}
		case 'b':
			if _, ok := v.(bool); !ok {
				return false
			}
		case 'i':
			if _, ok := parseStrictJSONInt(v); !ok {
				return false
			}
		case 'o':
			if _, ok := v.(map[string]any); !ok {
				return false
			}
		case 'a':
			if arr, ok := v.([]any); !ok || (sp.cap > 0 && len(arr) > sp.cap) {
				return false
			}
		case 'l':
			if arr, ok := v.([]any); !ok || (sp.cap > 0 && len(arr) > sp.cap) ||
				slices.ContainsFunc(arr, func(x any) bool { _, ok := x.(string); return !ok }) {
				return false
			}
		case 'm':
			m, ok := v.(map[string]any)
			if !ok || (sp.cap > 0 && len(m) > sp.cap) {
				return false
			}
			for _, val := range m {
				if _, ok := val.(string); !ok {
					return false
				}
			}
		}
	}
	return true
}

func checkBackupV2Schema(raw any, allowExport bool) bool {
	if !checkObj(raw, backupV2Spec, nil) {
		return false
	}
	obj := raw.(map[string]any)
	if ver, _ := parseStrictJSONInt(obj["version"]); ver != backupVersionV2 {
		return false
	}
	var sExt, nExt, rExt map[string]fieldSpec
	if allowExport {
		sExt, nExt, rExt = subExportExtra, nodeExportExt, routeExportExt
	}
	if subs, ok := obj["subscriptions"].([]any); ok {
		for _, s := range subs {
			if !checkObj(s, subSpec, sExt) {
				return false
			}
			sm := s.(map[string]any)
			if st, ok := sm["sharingStatus"].(string); ok && st != "" && st != "eligible" && st != "sharing_disabled" && st != "sharing_refresh_required" && st != "unconfirmed" {
				return false
			}
			for _, k := range []string{"nodes", "hiddenNodes"} {
				if arr, ok := sm[k].([]any); ok && slices.ContainsFunc(arr, func(n any) bool { return !checkObj(n, nodeSpec, nExt) }) {
					return false
				}
			}
		}
	}
	if routes, ok := obj["routes"].([]any); ok {
		for _, r := range routes {
			if !checkObj(r, routeSpec, rExt) {
				return false
			}
			if p, ok := r.(map[string]any)["policy"]; ok && !checkPolicySchema(p) {
				return false
			}
		}
	}
	if groups, ok := obj["policyGroups"].([]any); ok {
		for _, g := range groups {
			if !checkObj(g, groupSpec, nil) {
				return false
			}
			gm := g.(map[string]any)
			if reason, ok := gm["blockedReason"].(string); ok && !validUnavailableReason(reason) {
				return false
			}
			if slices.ContainsFunc(gm["members"].([]any), func(m any) bool {
				return !checkObj(m, memberSpec, nil) || !checkObj(m.(map[string]any)["server"], serverSpec, nil)
			}) {
				return false
			}
		}
	}
	return true
}

func checkTargetSchema(raw any) bool {
	obj, ok := raw.(map[string]any)
	if !ok {
		return false
	}
	switch obj["kind"] {
	case "block", "direct", "proxy":
		return len(obj) == 1
	case "server":
		return len(obj) == 2 && checkObj(obj["server"], serverSpec, nil)
	case "group":
		_, ok := obj["groupId"].(string)
		return len(obj) == 2 && ok
	case "unavailable":
		r, ok := obj["reason"].(string)
		return len(obj) == 2 && ok && validUnavailableReason(r)
	default:
		return false
	}
}

func checkPolicySchema(raw any) bool {
	if !checkObj(raw, policySpec, nil) {
		return false
	}
	obj := raw.(map[string]any)
	if ver, _ := parseStrictJSONInt(obj["version"]); ver != 1 {
		return false
	}
	for _, item := range obj["rules"].([]any) {
		r, ok := item.(map[string]any)
		if !ok {
			return false
		}
		switch r["kind"] {
		case "builtin":
			act, _ := r["action"].(string)
			if len(r) != 2 || (act != "block" && act != "direct" && act != "proxy") {
				return false
			}
		case "custom":
			if !checkObj(r, customSpec, nil) || !checkTargetSchema(r["target"]) {
				return false
			}
		case "managed":
			if _, ok := r["sourceId"].(string); len(r) != 3 || !ok || !checkTargetSchema(r["target"]) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------------------
// Graph validation & sanitization for Backup v2
// ---------------------------------------------------------------------------

func validUnavailableReason(s string) bool {
	return s == "missing" || s == "identityChanged" || s == "unsupportedChain" || s == "excluded"
}

func validManagedSourceID(s string) bool {
	return len(s) > 0 && len(s) <= 128 && strings.IndexFunc(s, func(r rune) bool {
		return !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.')
	}) < 0
}

func validPolicyID(s string) bool {
	return s != "." && !strings.Contains(s, "..") && validManagedSourceID(s)
}

func validatePolicyGroupClosure(groups []BackupPolicyGroup, visibleServers map[BackupServerRef]bool) (map[string]bool, error) {
	if len(groups) > maxBackupPolicyGroups {
		return nil, ErrInvalidBackup
	}
	groupIDs, total := make(map[string]bool, len(groups)), 0
	for i := range groups {
		g := &groups[i]
		if !validPolicyID(g.ID) || groupIDs[g.ID] || len(g.Name) > maxBackupPolicyGroupNameBytes*4 ||
			strings.IndexFunc(g.Name, unicode.IsControl) >= 0 || len(g.Members) > maxBackupPolicyGroupMembers {
			return nil, ErrInvalidBackup
		}
		if g.Name = strings.TrimSpace(g.Name); g.Name == "" || len(g.Name) > maxBackupPolicyGroupNameBytes {
			return nil, ErrInvalidBackup
		}
		g.Members = nonNilSlice(g.Members)
		groupIDs[g.ID] = true
		total += len(g.Members)
		if total > maxBackupPolicyTotalMemberships {
			return nil, ErrInvalidBackup
		}
		memberIDs, servers := make(map[string]bool, len(g.Members)), make(map[BackupServerRef]bool, len(g.Members))
		for _, m := range g.Members {
			if !validPolicyID(m.ID) || !validBackupIDRe.MatchString(m.Server.SubscriptionID) || !validBackupIDRe.MatchString(m.Server.NodeID) ||
				memberIDs[m.ID] || servers[m.Server] || !visibleServers[m.Server] {
				return nil, ErrInvalidBackup
			}
			memberIDs[m.ID], servers[m.Server] = true, true
		}
		switch g.Strategy {
		case "select":
			if (g.SelectedMemberID != "") == (g.BlockedReason != "") || (g.SelectedMemberID != "" && !memberIDs[g.SelectedMemberID]) {
				return nil, ErrInvalidBackup
			}
		case "fallback", "url-test":
			if g.SelectedMemberID != "" || (g.BlockedReason != "" && len(g.Members) > 0) {
				return nil, ErrInvalidBackup
			}
		default:
			return nil, ErrInvalidBackup
		}
	}
	return groupIDs, nil
}

func validateBackupMatcher(target string, isIP bool) bool {
	if target == "" || len(target) > maxBackupPolicyMatcherBytes || !utf8.ValidString(target) ||
		strings.IndexFunc(target, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		return false
	}
	bare := strings.TrimLeft(target, "!")
	geoCode, hasGeoCode := "", false
	if c, ok := strings.CutPrefix(bare, "geoip:"); ok {
		geoCode, hasGeoCode = c, true
	} else if c, ok := strings.CutPrefix(bare, "geosite:"); ok {
		geoCode, hasGeoCode = c, true
	}
	for _, prefix := range []string{"ext:", "ext-ip:", "ext-domain:", "ext-site:"} {
		if rest, ok := strings.CutPrefix(bare, prefix); ok {
			file, code, sep := strings.Cut(rest, ":")
			if !sep || file == "" || strings.HasPrefix(file, "/") || strings.Contains(file, `\`) ||
				strings.Contains(file, "://") || strings.ContainsAny(code, `/\:`) ||
				slices.ContainsFunc(strings.Split(file, "/"), func(s string) bool { return s == "" || s == "." || s == ".." }) {
				return false
			}
			geoCode, hasGeoCode = code, true
			break
		}
	}
	if hasGeoCode {
		if c := strings.TrimLeft(geoCode, "!"); c == "" || strings.HasPrefix(c, "@") || strings.HasSuffix(c, "@") || strings.Contains(c, "@@") {
			return false
		}
	}
	if isIP {
		if strings.HasPrefix(bare, "geoip:") || strings.HasPrefix(bare, "ext:") || strings.HasPrefix(bare, "ext-ip:") {
			return true
		}
		addrStr, prefixStr, hasPrefix := strings.Cut(bare, "/")
		addr, err := netip.ParseAddr(addrStr)
		if err != nil || addr.Zone() != "" {
			return false
		}
		if !hasPrefix {
			return true
		}
		bits, err := strconv.Atoi(prefixStr)
		maxBits := 128
		if addr.Is4() || addr.Is4In6() {
			maxBits = 32
		}
		return prefixStr != "" && strings.IndexFunc(prefixStr, func(r rune) bool { return r < '0' || r > '9' }) < 0 && err == nil && bits >= 0 && bits <= maxBits
	}
	if pat, ok := strings.CutPrefix(target, "regexp:"); ok {
		_, err := regexp.Compile(pat)
		return pat != "" && err == nil
	}
	if sub, ok := strings.CutPrefix(target, "dotless:"); ok {
		_, err := regexp.Compile(`^[^.]*` + sub + `[^.]*$`)
		return !strings.Contains(sub, ".") && err == nil
	}
	if rest, ok := strings.CutPrefix(target, "domain:"); ok && strings.TrimLeft(rest, ".") == "" {
		return false
	}
	if rest, ok := strings.CutPrefix(target, "full:"); ok && rest == "" {
		return false
	}
	if rest, ok := strings.CutPrefix(target, "keyword:"); ok && rest == "" {
		return false
	}
	isExt := strings.HasPrefix(bare, "ext:") || strings.HasPrefix(bare, "ext-domain:") || strings.HasPrefix(bare, "ext-site:")
	return !strings.HasPrefix(bare, "geoip:") && !strings.HasPrefix(bare, "ext-ip:") &&
		!strings.Contains(target, "://") && !strings.Contains(target, `\`) && (isExt || !strings.Contains(target, "/"))
}

func validateBackupRoutePolicy(route *BackupRouteV2, subIDs, routeIDs map[string]bool, visibleServers map[BackupServerRef]bool, groupIDs, referencedGroups map[string]bool) error {
	if !validBackupIDRe.MatchString(route.ID) || routeIDs[route.ID] || route.Profile == nil ||
		(route.ProviderSubscriptionID != "" && (!subIDs[route.ProviderSubscriptionID] || route.ProviderProfile == nil)) ||
		(route.ProviderSubscriptionID == "" && route.ProviderProfile != nil) {
		return ErrInvalidBackup
	}
	routeIDs[route.ID] = true
	projected, routingManaged, dnsManaged, err := validateAndProjectHappProfile(route.Profile)
	if err != nil {
		return ErrInvalidBackup
	}
	route.Profile = projected
	if route.ProviderProfile != nil {
		projProv, _, _, err := validateAndProjectHappProfile(route.ProviderProfile)
		if err != nil {
			return ErrInvalidBackup
		}
		route.ProviderProfile = projProv
	}
	profileOrder, hasOrder := "", false
	if s, ok := route.Profile["RouteOrder"].(string); ok && s != "" {
		profileOrder, hasOrder = s, true
	}
	if route.Policy == nil {
		return nil
	}
	p := route.Policy
	if p.Version != 1 || len(p.Rules) > maxBackupPolicyRules {
		return ErrInvalidBackup
	}
	var seenBuiltins [3]bool
	var builtinOrder []string
	customIDs, managedIDs, totalMatchers := map[string]bool{}, map[string]bool{}, 0
	checkTarget := func(t *BackupPolicyTarget) error {
		if t == nil {
			return ErrInvalidBackup
		}
		switch t.Kind {
		case "block", "direct", "proxy", "unavailable":
			return nil
		case "server":
			if t.Server == nil || !visibleServers[*t.Server] {
				return ErrInvalidBackup
			}
			return nil
		case "group":
			if !validPolicyID(t.GroupID) || !groupIDs[t.GroupID] {
				return ErrInvalidBackup
			}
			if referencedGroups != nil {
				referencedGroups[t.GroupID] = true
			}
			return nil
		default:
			return ErrInvalidBackup
		}
	}
	for i := range p.Rules {
		rule := &p.Rules[i]
		switch rule.Kind {
		case "builtin":
			idx := map[string]int{"block": 0, "direct": 1, "proxy": 2}[rule.Action]
			if (rule.Action != "block" && rule.Action != "direct" && rule.Action != "proxy") || seenBuiltins[idx] {
				return ErrInvalidBackup
			}
			seenBuiltins[idx] = true
			builtinOrder = append(builtinOrder, rule.Action)
		case "custom":
			rule.Domains, rule.IPs = nonNilSlice(rule.Domains), nonNilSlice(rule.IPs)
			if !validPolicyID(rule.ID) || customIDs[rule.ID] || len(rule.Domains)+len(rule.IPs) == 0 {
				return ErrInvalidBackup
			}
			customIDs[rule.ID] = true
			totalMatchers += len(rule.Domains) + len(rule.IPs)
			if totalMatchers > maxBackupPolicyMatchers {
				return ErrInvalidBackup
			}
			seen := make(map[string]bool, len(rule.Domains)+len(rule.IPs))
			for _, d := range rule.Domains {
				if !validateBackupMatcher(d, false) || seen[d] {
					return ErrInvalidBackup
				}
				seen[d] = true
			}
			for _, ip := range rule.IPs {
				if !validateBackupMatcher(ip, true) || seen[ip] {
					return ErrInvalidBackup
				}
				seen[ip] = true
			}
			if err := checkTarget(rule.Target); err != nil {
				return err
			}
		case "managed":
			if !validManagedSourceID(rule.SourceID) || managedIDs[rule.SourceID] || dnsManaged[rule.SourceID] || !routingManaged[rule.SourceID] {
				return ErrInvalidBackup
			}
			managedIDs[rule.SourceID] = true
			if err := checkTarget(rule.Target); err != nil {
				return err
			}
		default:
			return ErrInvalidBackup
		}
	}
	if !seenBuiltins[0] || !seenBuiltins[1] || !seenBuiltins[2] || len(managedIDs) != len(routingManaged) ||
		(hasOrder && profileOrder != strings.Join(builtinOrder, "-")) {
		return ErrInvalidBackup
	}
	return nil
}

func validateNormalizedCatalogBackupV2(backup *CatalogBackupV2, opts BackupOptions) error {
	if backup.Version != backupVersionV2 || len(backup.Subscriptions) > maxBackupSources || len(backup.Routes) > maxBackupRoutes {
		return ErrInvalidBackup
	}
	subIDs, nodeIDs, routeIDs, selectable := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	visibleServers := map[BackupServerRef]bool{}
	for i := range backup.Subscriptions {
		s := &backup.Subscriptions[i]
		if !validBackupIDRe.MatchString(s.ID) || subIDs[s.ID] || len(s.Name) > 1024 ||
			len(s.Nodes)+len(s.HiddenNodes) > maxBackupNodes || validateBackupSubMeta(s) != nil {
			return ErrInvalidBackup
		}
		subIDs[s.ID] = true
		s.Nodes = nonNilSlice(s.Nodes)
		for j := range s.Nodes {
			if err := validBackupNodeWithOptions(&s.Nodes[j], nodeIDs, opts, true); err != nil {
				return err
			}
			if s.Nodes[j].Format == "xrayProfile" {
				selectable[s.Nodes[j].ID] = true
				visibleServers[BackupServerRef{s.ID, s.Nodes[j].ID}] = true
			}
		}
		for j := range s.HiddenNodes {
			if err := validBackupNodeWithOptions(&s.HiddenNodes[j], nodeIDs, opts, true); err != nil {
				return err
			}
		}
	}
	groupIDs, err := validatePolicyGroupClosure(backup.PolicyGroups, visibleServers)
	if err != nil {
		return err
	}
	referencedGroups := map[string]bool{}
	for i := range backup.Routes {
		if err := validateBackupRoutePolicy(&backup.Routes[i], subIDs, routeIDs, visibleServers, groupIDs, referencedGroups); err != nil {
			return err
		}
	}
	for _, g := range backup.PolicyGroups {
		if len(g.Members) == 0 && !referencedGroups[g.ID] {
			return ErrInvalidBackup
		}
	}
	for sub, route := range backup.Assignments {
		if !subIDs[sub] || !routeIDs[route] {
			return ErrInvalidBackup
		}
	}
	if backup.SelectedNodeID != "" && !selectable[backup.SelectedNodeID] {
		return ErrInvalidBackup
	}
	backup.Subscriptions = nonNilSlice(backup.Subscriptions)
	backup.Routes = nonNilSlice(backup.Routes)
	backup.PolicyGroups = nonNilSlice(backup.PolicyGroups)
	if backup.Assignments == nil {
		backup.Assignments = map[string]string{}
	}
	encoded, err := marshalCompactNoEscape(backup)
	if err != nil || len(encoded) > maxBackupBytes {
		return ErrInvalidBackup
	}
	return nil
}

func sourceExclusionReason(s *backupExportSub) string {
	if s.HideURL || s.SharingStatus == "sharing_disabled" ||
		slices.ContainsFunc(s.Nodes, func(n backupExportNode) bool { return n.HideURL }) ||
		slices.ContainsFunc(s.HiddenNodes, func(n backupExportNode) bool { return n.HideURL }) {
		return "sharing_disabled"
	}
	if s.SharingStatus == "sharing_refresh_required" {
		return "sharing_refresh_required"
	}
	if s.SharingStatus == "unconfirmed" || (s.Confirmed != nil && !*s.Confirmed) ||
		(s.URL != "" && s.Confirmed == nil && s.SharingStatus == "") {
		return "unconfirmed"
	}
	return ""
}

func sanitizeBackupExportV2(doc *backupExportDoc, opts BackupOptions) (*SanitizedCatalogBackupV2, error) {
	if doc.Version != backupVersionV2 || len(doc.Subscriptions) > maxBackupSources || len(doc.Routes) > maxBackupRoutes {
		return nil, ErrInvalidBackup
	}
	allSubs, allNodes, allRoutes := map[string]bool{}, map[string]bool{}, map[string]bool{}
	allVisible, selectableOwner, excludedSubs := map[BackupServerRef]bool{}, map[string]string{}, map[string]bool{}
	var counts BackupExclusionCounts

	for i := range doc.Subscriptions {
		s := &doc.Subscriptions[i]
		if !validBackupIDRe.MatchString(s.ID) || allSubs[s.ID] || len(s.Name) > 1024 || len(s.Nodes)+len(s.HiddenNodes) > maxBackupNodes {
			return nil, ErrInvalidBackup
		}
		allSubs[s.ID] = true
		if reason := sourceExclusionReason(s); reason != "" {
			excludedSubs[s.ID] = true
			counts.TotalExcludedSources++
			counts.ExcludedNodes += len(s.Nodes)
			counts.ExcludedHiddenNodes += len(s.HiddenNodes)
			switch reason {
			case "sharing_disabled":
				counts.SharingDisabledSources++
			case "sharing_refresh_required":
				counts.SharingRefreshRequiredSources++
			case "unconfirmed":
				counts.UnconfirmedSources++
			}
		}
		for _, pair := range []struct {
			list    []backupExportNode
			visible bool
		}{{s.Nodes, true}, {s.HiddenNodes, false}} {
			for _, n := range pair.list {
				if !validBackupIDRe.MatchString(n.ID) || allNodes[n.ID] || len(allNodes) >= maxBackupNodes ||
					len(n.Name) > 1024 || len(n.ProviderName) > 1024 || n.Config == nil || (n.Format != "xrayProfile" && n.Format != "telegram") {
					return nil, ErrInvalidBackup
				}
				allNodes[n.ID] = true
				if pair.visible && n.Format == "xrayProfile" {
					allVisible[BackupServerRef{s.ID, n.ID}] = true
					selectableOwner[n.ID] = s.ID
				}
			}
		}
	}
	allGroups, err := validatePolicyGroupClosure(doc.PolicyGroups, allVisible)
	if err != nil {
		return nil, err
	}
	excludedRoutes := map[string]bool{}
	for i := range doc.Routes {
		r := &doc.Routes[i]
		if err := validateBackupRoutePolicy(&r.BackupRouteV2, allSubs, allRoutes, allVisible, allGroups, nil); err != nil {
			return nil, err
		}
		isExcluded := r.HideURL || (r.ProviderSubscriptionID != "" && excludedSubs[r.ProviderSubscriptionID])
		for _, dep := range r.DerivedFromSubscriptionIDs {
			if !validBackupIDRe.MatchString(dep) || !allSubs[dep] {
				return nil, ErrInvalidBackup
			}
			isExcluded = isExcluded || excludedSubs[dep]
		}
		if isExcluded {
			excludedRoutes[r.ID] = true
			counts.ExcludedRoutes++
		}
	}
	for subID, routeID := range doc.Assignments {
		if !allSubs[subID] || !allRoutes[routeID] {
			return nil, ErrInvalidBackup
		}
	}
	if doc.SelectedNodeID != "" {
		owner, ok := selectableOwner[doc.SelectedNodeID]
		if !ok {
			return nil, ErrInvalidBackup
		}
		counts.ClearedSelection = excludedSubs[owner]
	}

	out := &CatalogBackupV2{
		Version: backupVersionV2, Subscriptions: []BackupSubscription{}, Routes: []BackupRouteV2{},
		Assignments: map[string]string{}, PolicyGroups: []BackupPolicyGroup{},
	}
	if doc.SelectedNodeID != "" && !counts.ClearedSelection {
		out.SelectedNodeID = doc.SelectedNodeID
	}
	stripNodes := func(in []backupExportNode) []BackupNode {
		if in == nil {
			return nil
		}
		res := make([]BackupNode, len(in))
		for i, n := range in {
			res[i] = n.BackupNode
		}
		return res
	}
	for _, s := range doc.Subscriptions {
		if !excludedSubs[s.ID] {
			out.Subscriptions = append(out.Subscriptions, BackupSubscription{
				ID: s.ID, Name: s.Name, URL: s.URL, ShareLink: s.ShareLink, Nodes: stripNodes(s.Nodes),
				FallbackHosts: s.FallbackHosts, FetchOptions: s.FetchOptions, ManualRouting: s.ManualRouting, HiddenNodes: stripNodes(s.HiddenNodes),
			})
		}
	}
	referencedByRetained := map[string]bool{}
	for _, r := range doc.Routes {
		if excludedRoutes[r.ID] {
			continue
		}
		nr := r.BackupRouteV2
		if nr.Policy != nil {
			np := &BackupRoutingPolicy{Version: nr.Policy.Version, Rules: make([]BackupPolicyRule, len(nr.Policy.Rules))}
			for i, rule := range nr.Policy.Rules {
				nrule := rule
				if rule.Target != nil {
					nt := *rule.Target
					if nt.Kind == "server" && excludedSubs[nt.Server.SubscriptionID] {
						nt = BackupPolicyTarget{Kind: "unavailable", Reason: "excluded"}
						counts.UnavailableTargets++
					} else if nt.Kind == "group" {
						referencedByRetained[nt.GroupID] = true
					}
					nrule.Target = &nt
				}
				np.Rules[i] = nrule
			}
			nr.Policy = np
		}
		out.Routes = append(out.Routes, nr)
	}
	for _, g := range doc.PolicyGroups {
		kept := make([]BackupPolicyGroupMember, 0, len(g.Members))
		removedAny, selectedRemoved := false, false
		for _, m := range g.Members {
			if excludedSubs[m.Server.SubscriptionID] {
				counts.RemovedGroupMembers++
				removedAny = true
				selectedRemoved = selectedRemoved || (g.Strategy == "select" && g.SelectedMemberID == m.ID)
				continue
			}
			kept = append(kept, m)
		}
		ng := BackupPolicyGroup{ID: g.ID, Name: g.Name, Strategy: g.Strategy, Members: kept, SelectedMemberID: g.SelectedMemberID, BlockedReason: g.BlockedReason}
		if selectedRemoved {
			ng.SelectedMemberID, ng.BlockedReason = "", "excluded"
		}
		if len(ng.Members) == 0 {
			if !referencedByRetained[ng.ID] {
				counts.DroppedEmptyGroups++
				continue
			}
			if removedAny {
				ng.BlockedReason = "excluded"
			} else if ng.Strategy == "select" && ng.BlockedReason == "" {
				ng.BlockedReason = "missing"
			}
			counts.RetainedEmptyGroups++
		}
		if selectedRemoved {
			counts.BlockedManualGroups++
		}
		out.PolicyGroups = append(out.PolicyGroups, ng)
	}
	for subID, routeID := range doc.Assignments {
		if excludedSubs[subID] || excludedRoutes[routeID] {
			counts.ExcludedAssignments++
			continue
		}
		out.Assignments[subID] = routeID
	}
	if err := validateNormalizedCatalogBackupV2(out, opts); err != nil {
		return nil, err
	}
	return &SanitizedCatalogBackupV2{Catalog: out, Excluded: counts}, nil
}

// ---------------------------------------------------------------------------
// Closed Happ routing profile & Xray node config validation / projection
// ---------------------------------------------------------------------------

var (
	happAliases = map[string]string{
		"RemoteDNSIp":   "RemoteDNSIP",
		"DomesticDNSIp": "DomesticDNSIP",
		"GeoipUrl":      "Geoipurl",
		"GeositeUrl":    "Geositeurl",
		"FakeDns":       "FakeDNS",
		"useChunkFiles": "UseChunkFiles",
	}
	happManagedSpec = map[string]fieldSpec{
		"id": {true, 'S', 0}, "url": {true, 'S', 0}, "destination": {true, 'S', 0}, "matchMode": {true, 'S', 0},
	}
	happDnsLookupsSpec = map[string]fieldSpec{
		"Version": {true, 'i', 0}, "Resolvers": {true, 'a', 4}, "SystemDomains": {false, 'l', 1024},
	}
	happDnsRowSpec = map[string]fieldSpec{
		"Type": {true, 'S', 0}, "Url": {false, 's', 0}, "IP": {false, 's', 0}, "Domains": {false, 'l', maxBackupPolicyMatchers}, "Lists": {false, 'l', maxBackupManagedSources},
	}
)

func validHappURL(raw string, httpsOnly bool) bool {
	if raw == "" || len(raw) > 8192 || strings.IndexFunc(raw, unicode.IsControl) >= 0 {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil {
		return false
	}
	return u.Scheme == "https" || (!httpsOnly && u.Scheme == "http")
}

func validNoZoneIP(raw string) bool {
	addr, err := netip.ParseAddr(raw)
	return err == nil && addr.Zone() == ""
}

func validHappDNSSite(s string) bool {
	if s == "" || len(s) > 512 || !utf8.ValidString(s) || strings.Contains(s, "/") ||
		strings.IndexFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		return false
	}
	_, err := netip.ParseAddr(s)
	return err != nil
}

func validHappTextBool(v any) (string, bool) {
	switch x := v.(type) {
	case bool:
		if x {
			return "true", true
		}
		return "false", true
	case string:
		if x == "true" || x == "false" {
			return x, true
		}
	}
	return "", false
}

func validHappStringList(v any, maxLen int, check func(string) bool) ([]any, bool) {
	arr, ok := v.([]any)
	if !ok || len(arr) > maxLen {
		return nil, false
	}
	out := make([]any, len(arr))
	for i, item := range arr {
		s, ok := item.(string)
		if !ok || (check != nil && !check(s)) {
			return nil, false
		}
		out[i] = s
	}
	return out, true
}

func validHappSystemDNSName(raw string) bool {
	if raw == "" || len(raw) > 255 || strings.IndexFunc(raw, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		return false
	}
	host := strings.TrimSuffix(strings.TrimPrefix(raw, "*."), ".")
	if host == "" || strings.Contains(host, "*") || strings.Contains(host, "..") || strings.ContainsAny(host, "/:@?#") {
		return false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return false
	}
	return !strings.HasPrefix(host, ".") && !strings.HasSuffix(host, ".")
}

func validateAndProjectHappProfile(raw map[string]any) (map[string]any, map[string]bool, map[string]bool, error) {
	if len(raw) == 0 {
		return nil, nil, nil, ErrInvalidBackup
	}
	out := make(map[string]any, len(raw))
	routingManaged, dnsManaged := map[string]bool{}, map[string]bool{}
	totalTargets := 0
	siteCheck := func(s string) bool {
		return s != "" && len(s) <= 512 && utf8.ValidString(s) &&
			strings.IndexFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) < 0
	}
	ipCheck := func(s string) bool { return validateBackupMatcher(s, true) }
	checkStr := func(v any, okFn func(string) bool) (string, bool) {
		s, ok := v.(string)
		return s, ok && okFn(s)
	}

	for rawKey, val := range raw {
		key := rawKey
		if canon, ok := happAliases[rawKey]; ok {
			key = canon
		}
		if _, dup := out[key]; dup {
			return nil, nil, nil, ErrInvalidBackup
		}
		var ok bool
		switch key {
		case "ManagedSources":
			arr, isArr := val.([]any)
			if !isArr || len(arr) > maxBackupManagedSources {
				return nil, nil, nil, ErrInvalidBackup
			}
			seen, projected := make(map[string]bool, len(arr)), make([]any, len(arr))
			for i, item := range arr {
				if !checkObj(item, happManagedSpec, nil) {
					return nil, nil, nil, ErrInvalidBackup
				}
				m := item.(map[string]any)
				id, u, dest, mode := m["id"].(string), m["url"].(string), m["destination"].(string), m["matchMode"].(string)
				if !validManagedSourceID(id) || seen[id] || !validHappURL(u, false) || (mode != "exact" && mode != "subdomains") {
					return nil, nil, nil, ErrInvalidBackup
				}
				seen[id] = true
				switch dest {
				case "block", "direct", "proxy":
					routingManaged[id] = true
				case "dns":
					dnsManaged[id] = true
				default:
					return nil, nil, nil, ErrInvalidBackup
				}
				projected[i] = map[string]any{"id": id, "url": u, "destination": dest, "matchMode": mode}
			}
			out[key], ok = projected, true
		case "Name":
			if val == nil {
				ok = true
			} else {
				out[key], ok = checkStr(val, func(s string) bool { return s != "" && len(s) <= 128 && strings.IndexFunc(s, unicode.IsControl) < 0 })
			}
		case "GlobalProxy", "FakeDNS", "UseChunkFiles":
			out[key], ok = validHappTextBool(val)
		case "RouteOrder":
			out[key], ok = checkStr(val, func(s string) bool { return validRouteOrders[s] })
		case "DomainStrategy":
			out[key], ok = checkStr(val, func(s string) bool { return s == "AsIs" || s == "IPIfNonMatch" || s == "IPOnDemand" })
		case "RemoteDNSType", "DomesticDNSType":
			out[key], ok = checkStr(val, func(s string) bool { return s == "DoH" || s == "DoU" })
		case "RemoteDNSDomain", "DomesticDNSDomain":
			out[key], ok = checkStr(val, func(s string) bool { return s == "" || validHappURL(s, true) })
		case "RemoteDNSIP", "DomesticDNSIP", "RemoteDns", "DomesticDns":
			out[key], ok = checkStr(val, func(s string) bool { return s == "" || validNoZoneIP(s) })
		case "Geoipurl", "Geositeurl":
			out[key], ok = checkStr(val, func(s string) bool { return s == "" || validHappURL(s, false) })
		case "LastUpdated":
			switch x := val.(type) {
			case nil:
				ok = true
			case string:
				out[key], ok = x, len(x) <= 128 && strings.IndexFunc(x, unicode.IsControl) < 0
			case json.Number:
				if u, err := strconv.ParseUint(x.String(), 10, 64); err == nil {
					out[key], ok = json.Number(strconv.FormatUint(u, 10)), true
				}
			}
		case "DomesticDNSDomains", "DirectSites", "ProxySites", "BlockSites", "DirectIp", "ProxyIp", "BlockIp":
			fn := siteCheck
			if key == "DomesticDNSDomains" {
				fn = validHappDNSSite
			} else if strings.HasSuffix(key, "Ip") {
				fn = ipCheck
			}
			var list []any
			list, ok = validHappStringList(val, maxBackupPolicyMatchers, fn)
			totalTargets += len(list)
			out[key] = list
		case "DnsHosts":
			m, isMap := val.(map[string]any)
			if isMap && len(m) <= 4096 {
				hosts := make(map[string]any, len(m))
				ok = true
				for hk, hv := range m {
					ip, isStr := hv.(string)
					if !isStr || hk == "" || len(hk) > 253 || strings.IndexFunc(hk, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 || !validNoZoneIP(ip) {
						ok = false
						break
					}
					hosts[hk] = ip
				}
				out[key] = hosts
			}
		case "DnsLookups":
			out[key], ok = val, checkObj(val, happDnsLookupsSpec, nil)
		}
		if !ok {
			return nil, nil, nil, ErrInvalidBackup
		}
	}
	if rawLookups, ok := out["DnsLookups"].(map[string]any); ok {
		ver, _ := parseStrictJSONInt(rawLookups["Version"])
		rows := rawLookups["Resolvers"].([]any)
		if ver != 1 || len(rows) == 0 || len(rows) > 4 {
			return nil, nil, nil, ErrInvalidBackup
		}
		hasDefault, namedLists, projRows := false, map[string]bool{}, make([]any, len(rows))
		for i, item := range rows {
			if !checkObj(item, happDnsRowSpec, nil) {
				return nil, nil, nil, ErrInvalidBackup
			}
			rm := item.(map[string]any)
			kind, uStr, ipStr := rm["Type"].(string), "", ""
			if s, ok := rm["Url"].(string); ok {
				uStr = s
			}
			if s, ok := rm["IP"].(string); ok {
				ipStr = s
			}
			if !((kind == "DoH" && validHappURL(uStr, true) && (ipStr == "" || validNoZoneIP(ipStr))) ||
				(kind == "DoU" && validNoZoneIP(ipStr) && uStr == "")) {
				return nil, nil, nil, ErrInvalidBackup
			}
			pr := map[string]any{"Type": kind}
			if uStr != "" {
				pr["Url"] = uStr
			}
			if ipStr != "" {
				pr["IP"] = ipStr
			}
			_, hasDomains := rm["Domains"]
			if hasDomains {
				domains, ok := validHappStringList(rm["Domains"], maxBackupPolicyMatchers, validHappDNSSite)
				if !ok {
					return nil, nil, nil, ErrInvalidBackup
				}
				totalTargets += len(domains)
				pr["Domains"] = domains
			} else {
				hasDefault = true
			}
			if rawLists, ok := rm["Lists"]; ok {
				lists, ok := validHappStringList(rawLists, maxBackupManagedSources, validManagedSourceID)
				if !ok {
					return nil, nil, nil, ErrInvalidBackup
				}
				for _, rawLid := range lists {
					lid := rawLid.(string)
					if !hasDomains || !dnsManaged[lid] || namedLists[lid] {
						return nil, nil, nil, ErrInvalidBackup
					}
					namedLists[lid] = true
				}
				if len(lists) > 0 {
					pr["Lists"] = lists
				}
			}
			projRows[i] = pr
		}
		if !hasDefault || len(namedLists) != len(dnsManaged) {
			return nil, nil, nil, ErrInvalidBackup
		}
		projLookups := map[string]any{"Version": json.Number("1"), "Resolvers": projRows}
		if rawSys, ok := rawLookups["SystemDomains"]; ok {
			sys, ok := validHappStringList(rawSys, 1024, validHappSystemDNSName)
			if !ok || len(sys) == 0 {
				return nil, nil, nil, ErrInvalidBackup
			}
			seen := map[string]bool{}
			for _, rawS := range sys {
				key := strings.ToLower(strings.TrimSuffix(rawS.(string), "."))
				if seen[key] {
					return nil, nil, nil, ErrInvalidBackup
				}
				seen[key] = true
			}
			projLookups["SystemDomains"] = sys
		}
		out["DnsLookups"] = projLookups
	}
	if len(out) == 0 || totalTargets > maxBackupPolicyMatchers {
		return nil, nil, nil, ErrInvalidBackup
	}
	return out, routingManaged, dnsManaged, nil
}

// Closed Xray client node config schema (byte-identical table shared with Rust).
// Every field carries an explicit value type tag; there is no untyped fallback.
type xraySchemaNode struct {
	fields map[string]string
}

func parseXraySchemas(table string) map[string]xraySchemaNode {
	out := map[string]xraySchemaNode{}
	for _, line := range strings.Split(strings.TrimSpace(table), "\n") {
		name, rest, _ := strings.Cut(line, "|")
		fields := map[string]string{}
		for _, entry := range strings.Fields(rest) {
			k, spec, ok := strings.Cut(entry, ":")
			if !ok || spec == "" {
				panic("invalid xray schema entry: " + entry)
			}
			fields[k] = spec
		}
		out[name] = xraySchemaNode{fields: fields}
	}
	return out
}

const xraySchemaTable = `top|remarks:s name:s log:O:log outbounds:X inbounds:A64:inbound dns:O:dns routing:O:routing observatory:O:obs burstObservatory:O:bobs policy:O:policy stats:E fakeDns:F:fakeDns fakedns:F:fakeDns elarniGroups:X
log|access:s error:s loglevel:s logLevel:s dnsLog:b maskAddress:s
outbound|protocol:s tag:s settings:X streamSettings:O:stream mux:O:mux targetStrategy:s sendThrough:s
mux|enabled:b concurrency:n xudpConcurrency:n xudpProxyUDP443:s
stream|network:s security:s tlsSettings:O:tls realitySettings:O:reality tcpSettings:O:tcp rawSettings:O:tcp kcpSettings:O:kcp wsSettings:O:ws grpcSettings:O:grpc httpupgradeSettings:O:httpup splithttpSettings:O:xhttp xhttpSettings:O:xhttp hysteriaSettings:O:hysteria masqueSettings:O:masque xdriveSettings:O:xdrive sockopt:O:sockopt finalmask:O:finalmask address:s port:ns method:s
tls|allowInsecure:b alpn:sa certificates:A:tlsCert cipherSuites:s curvePreferences:sa disableSystemRoot:b echConfigList:s echServerKeys:s echSockopt:O:sockopt enableSessionResumption:b fingerprint:s masterKeyLog:s maxVersion:s minVersion:s pinnedPeerCertSha256:s rejectUnknownSni:b serverName:s useSystemCA:b verifyPeerCertByName:ss
tlsCert|buildChain:b certificate:sa certificateFile:s key:sa keyFile:s ocspStapling:n oneTimeLoading:b usage:s
reality|dest:ns fingerprint:s limitFallbackDownload:O:limitFb limitFallbackUpload:O:limitFb masterKeyLog:s maxClientVer:s maxTimeDiff:n minClientVer:s mldsa65Seed:s mldsa65Verify:s password:s privateKey:s publicKey:s serverName:s serverNames:sa shortId:s shortIds:sa show:b spiderX:s target:ns type:s xver:n
limitFb|afterBytes:n bytesPerSec:n burstBytesPerSec:n
sockopt|acceptProxyProtocol:b addressPortStrategy:s customSockopt:A:customSO dialerProxy:s domainStrategy:s happyEyeballs:O:happyEye interface:s mark:n penetrate:b tcpCongestion:s tcpFastOpen:bn tcpKeepAliveIdle:n tcpKeepAliveInterval:n tcpMaxSeg:n tcpMptcp:b tcpUserTimeout:n tcpWindowClamp:n tproxy:s trustedXForwardedFor:sa v6only:b
happyEye|interleave:n maxConcurrentTry:n prioritizeIPv6:b tryDelayMs:n
customSO|level:s network:s opt:s system:s type:s value:s
ws|acceptProxyProtocol:b headers:M heartbeatPeriod:n host:s path:s
httpup|acceptProxyProtocol:b headers:M host:s path:s
grpc|authority:s health_check_timeout:n idle_timeout:n initial_windows_size:n multiMode:b permit_without_stream:b serviceName:s user_agent:s
tcp|acceptProxyProtocol:b header:O:tcpHdr
tcpHdr|type:s request:O:tcpReq response:O:tcpResp
tcpReq|version:s method:s path:sa headers:M
tcpResp|version:s status:s reason:s headers:M
kcp|cwndMultiplier:n downlinkCapacity:n header:O:kcpHdr maxSendingWindow:n mtu:n seed:s tti:n uplinkCapacity:n
kcpHdr|type:s domain:s
xhttp|downloadSettings:O:stream extra:O:xhttp h2Params:O:h2Params headers:M host:s mode:s noGRPCHeader:b noSSEHeader:b path:s scMaxBufferedPosts:n scMaxEachPostBytes:ns scMinPostsIntervalMs:ns scStreamUpServerSecs:ns seqKey:s seqPlacement:s serverMaxHeaderBytes:n sessionIDKey:s sessionIDLength:ns sessionIDPlacement:s sessionIDTable:s uplinkChunkSize:ns uplinkDataKey:s uplinkDataPlacement:s uplinkHTTPMethod:s xPaddingBytes:ns xPaddingHeader:s xPaddingKey:s xPaddingMethod:s xPaddingObfsMode:b xPaddingPlacement:s xmux:O:xmux
h2Params|AllowHTTP:b MaxConcurrentStreams:n MaxDecoderHeaderTableSize:n MaxEncoderHeaderTableSize:n MaxReadFrameSize:n MaxReceiveBufferPerConnection:n MaxReceiveBufferPerStream:n SendPingTimeout:n PingTimeout:n WriteByteTimeout:n PermitProhibitedCipherSuites:b StrictMaxConcurrentStreams:b
xmux|cMaxReuseTimes:ns hKeepAlivePeriod:n hMaxRequestTimes:ns hMaxReusableSecs:ns maxConcurrency:ns maxConnections:ns
hysteria|auth:s masquerade:O:masq udpIdleTimeout:ns version:n up:s down:s udphop:O:udphop initStreamReceiveWindow:n maxStreamReceiveWindow:n initConnectionReceiveWindow:n maxConnectionReceiveWindow:n maxIdleTimeout:n keepAlivePeriod:n disablePathMTUDiscovery:b
masq|type:s dir:s url:s rewriteHost:b xForwarded:b insecure:b content:s headers:M statusCode:n
udphop|mode:s interval:ns remoteIPs:sa remotePorts:ns
masque|headers:M host:s pass:s path:s user:s warp:O:warp xmux:O:xmux
warp|privateKey:s publicKey:s address:ss
xdrive|concurrency:n eagerWindowMs:n flushIntervalMs:n holeTimeoutMs:n maxPollIntervalMs:n pollIntervalMs:n remoteFolder:s s3:O:s3 secrets:sa segmentBytes:n service:s sessionTtlSeconds:n template:s xmux:O:xmux
s3|endpoint:s region:s bucket:s pathStyle:b
finalmask|tcp:A:maskItem udp:A:maskItem quicParams:O:quic
maskItem|type:s settings:O:maskSet
maskSet|blockedSourceIPs:sa allowedSourceIPs:sa delay:ns rand:ns randRange:ns capture:s type:s reuse:s transform:O:fmXform packet:s clients:AA:fmItem servers:AA:fmItem errors:AA:fmItem packets:s length:ns lengths:nsa delays:nsa maxSplit:ns reset:ns noise:A:fmNoise script:s mode:s client:A:fmItem server:A:fmItem header:s value:s password:s packetSize:ns ascii:s customTable:s custom_table:s customTables:sa custom_tables:sa paddingMin:n padding_min:n paddingMax:n padding_max:n domains:A:fmDom resolvers:A:fmRes extraPoll:n queriesPerSecond:n hostname:s profiles:A:fmProf dgram:b ips:sa url:s stunServers:sa tlsConfig:O:tls ipMode:s interval:ns remoteIPs:sa remotePorts:ns
fmItem|delay:ns rand:n randRange:ns capture:s type:s reuse:s transform:O:fmXform packet:s
fmXform|op:s args:A:fmArg
fmArg|type:s bytes:s u64:n reuse:s metadata:s transform:O:fmXform
fmNoise|delay:ns rand:ns randRange:ns type:s packet:s
fmDom|names:sa lenLimit:n labelLimit:n types:na edns0:n
fmRes|addrs:sa worker:n tlsConfig:O:tls quicConfig:O:quic
fmProf|username:s uuid:s texturesValue:s texturesSignature:s
quic|congestion:s debug:b bbrProfile:s brutalUp:s brutalDown:s brutalDisableLossCompensation:b initStreamReceiveWindow:n maxStreamReceiveWindow:n initConnectionReceiveWindow:n maxConnectionReceiveWindow:n maxIdleTimeout:n keepAlivePeriod:n disablePathMTUDiscovery:b disableChromeParrot:b disableGSO:b maxIncomingStreams:n disableStatelessReset:b
routing|domainStrategy:s domainMatcher:s rules:A:rule balancers:A:balancer
rule|type:s domain:ss domains:ss ip:ss port:ns sourcePort:ns localPort:ns network:ss source:ss sourceIP:ss localIP:ss user:ss vlessRoute:ns inboundTag:ss protocol:ss attrs:Ms outboundTag:s balancerTag:s ruleTag:s process:ss localOS:ss fallback:b
balancer|tag:s selector:sa fallbackTag:s strategy:O:balStrat
balStrat|type:s settings:O:balSet
balSet|costs:A:balCost baselines:sa expected:n maxRTT:s tolerance:n
balCost|regexp:b match:s value:n
dns|hosts:M servers:S:dnsSrv clientIp:s queryStrategy:s disableCache:b disableFallback:b disableFallbackIfMatch:b useSystemHosts:b tag:s enableParallelQuery:b serveStale:b serveExpiredTTL:n
dnsSrv|address:s port:n domains:sa expectIPs:sa expectedIPs:sa unexpectedIPs:sa skipFallback:b clientIp:s queryStrategy:s tag:s disableCache:b finalQuery:b timeoutMs:n systemLookup:b
obs|subjectSelector:sa probeURL:s probeInterval:s enableConcurrency:b
bobs|subjectSelector:sa pingConfig:O:pingCfg
pingCfg|destination:s connectivity:s interval:s sampling:n timeout:s httpMethod:s
policy|levels:L:polLvl system:O:polSys
polLvl|handshake:n connIdle:n uplinkOnly:n downlinkOnly:n statsUserUplink:b statsUserDownlink:b statsUserOnline:b bufferSize:n
polSys|statsInboundUplink:b statsInboundDownlink:b statsOutboundUplink:b statsOutboundDownlink:b
fakeDns|ipPool:s poolSize:n
inbound|tag:s listen:s port:ns protocol:s settings:O:inSet streamSettings:O:stream sniffing:O:sniff allocate:O:alloc
inSet|auth:s accounts:A:account users:A:users udp:b ip:s userLevel:n allowTransparent:b address:s port:ns network:ss followRedirect:b udpSocketFlows:n
account|user:s pass:s
sniff|enabled:b destOverride:sa domainsExcluded:sa ipsExcluded:sa metadataOnly:b routeOnly:b
alloc|strategy:s refresh:n concurrency:n
users|id:s encryption:s flow:s level:n email:s seed:s testpre:n testseed:na security:s experiments:s alterId:n user:s pass:s
p_freedom|targetStrategy:s domainStrategy:s redirect:s userLevel:n fragment:O:n_fragment noise:F:n_noise noises:A:n_noise proxyProtocol:n ipsBlocked:ss finalRules:A:n_finalRules
p_direct|targetStrategy:s domainStrategy:s redirect:s userLevel:n fragment:O:n_fragment noise:F:n_noise noises:A:n_noise proxyProtocol:n ipsBlocked:ss finalRules:A:n_finalRules
p_blackhole|response:O:n_response
p_block|response:O:n_response
p_loopback|inboundTag:s
p_dns|network:s address:s port:n userLevel:n nonIPQuery:s blockTypes:na
p_socks|servers:A:n_servers address:s port:n level:n email:s user:s pass:s
p_http|servers:A:n_servers address:s port:n level:n email:s user:s pass:s headers:M
p_vless|vnext:A:n_vnext address:s port:n level:n email:s id:s flow:s seed:s encryption:s testpre:n testseed:na
p_vmess|vnext:A:n_vnext address:s port:n level:n email:s id:s security:s experiments:s
p_trojan|servers:A:n_servers address:s port:n level:n email:s password:s flow:s
p_shadowsocks|servers:A:n_servers address:s port:n level:n email:s method:s password:s network:s
p_wireguard|secretKey:s address:ss peers:A:n_peers mtu:n reserved:na domainStrategy:s noKernelTun:b keepAlive:n keepAliveRange:nsa
p_amneziawg|secretKey:s address:ss peers:A:n_peers mtu:n reserved:na domainStrategy:s noKernelTun:b keepAlive:n keepAliveRange:nsa amnezia:O:n_amnezia
p_hysteria|address:s port:n version:n auth:s level:n email:s
p_tuic|address:s port:n uuid:s password:s congestionControl:s udpRelayMode:s zeroRttHandshake:b heartbeat:n
p_shadowquic|address:s port:n username:s password:s serverName:s alpn:sa congestionControl:s zeroRtt:b udpOverStream:b initialMtu:n minMtu:n
n_vnext|address:s port:n users:A:users
n_servers|address:s port:n users:A:users password:s flow:s level:n email:s method:s uot:b UoTVersion:n ivCheck:b
n_peers|publicKey:s preSharedKey:s endpoint:s keepAlive:n keepAliveRange:nsa allowedIPs:sa reserved:na
n_response|type:s customResponseData:s
n_fragment|packets:s length:ns interval:ns maxSplit:ns
n_noise|type:s packet:s delay:ns applyTo:s
n_finalRules|action:s network:ss port:ns ip:ss delay:ns logLevel:s blockDelay:ns
n_amnezia|jc:n jmin:n jmax:n s1:n s2:n s3:n s4:n h1:ns h2:ns h3:ns h4:ns i1:s i2:s i3:s i4:s i5:s`

var xraySchemas = parseXraySchemas(xraySchemaTable)

func isJSONNumber(v any) bool {
	switch x := v.(type) {
	case json.Number:
		f, err := strconv.ParseFloat(x.String(), 64)
		return err == nil && !math.IsNaN(f) && !math.IsInf(f, 0)
	case float64:
		return !math.IsNaN(x) && !math.IsInf(x, 0)
	case int, int32, int64, uint, uint32, uint64:
		return true
	default:
		return false
	}
}

func isStrSlice(v any) bool {
	arr, ok := v.([]any)
	return ok && !slices.ContainsFunc(arr, func(e any) bool { _, s := e.(string); return !s })
}

func isNumSlice(v any) bool {
	arr, ok := v.([]any)
	return ok && !slices.ContainsFunc(arr, func(e any) bool { return !isJSONNumber(e) })
}

func isNumOrStr(v any) bool {
	if _, ok := v.(string); ok {
		return true
	}
	return isJSONNumber(v)
}

func checkStrMap(v any) bool {
	m, ok := v.(map[string]any)
	if !ok {
		return false
	}
	for _, val := range m {
		if _, ok := val.(string); !ok {
			return false
		}
	}
	return true
}

func checkStrOrSliceMap(v any) bool {
	m, ok := v.(map[string]any)
	if !ok {
		return false
	}
	for _, val := range m {
		switch x := val.(type) {
		case string:
		case []any:
			if slices.ContainsFunc(x, func(e any) bool { _, ok := e.(string); return !ok }) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func isASCIIDigitKey(s string) bool {
	return len(s) > 0 && len(s) <= 10 && strings.IndexFunc(s, func(r rune) bool { return r < '0' || r > '9' }) < 0
}

func checkXraySchema(v any, name string, depth int) bool {
	if depth > 10 {
		return false
	}
	m, ok := v.(map[string]any)
	node, exists := xraySchemas[name]
	if !ok || !exists {
		return false
	}
	for k, val := range m {
		spec, allowed := node.fields[k]
		if !allowed {
			return false
		}
		kind, target, _ := strings.Cut(spec, ":")
		switch kind {
		case "X":
		case "s":
			if _, ok := val.(string); !ok {
				return false
			}
		case "b":
			if _, ok := val.(bool); !ok {
				return false
			}
		case "n":
			if !isJSONNumber(val) {
				return false
			}
		case "bn":
			if _, ok := val.(bool); !ok && !isJSONNumber(val) {
				return false
			}
		case "ns":
			if !isNumOrStr(val) {
				return false
			}
		case "sa":
			if !isStrSlice(val) {
				return false
			}
		case "ss":
			if _, ok := val.(string); !ok && !isStrSlice(val) {
				return false
			}
		case "na":
			if !isNumSlice(val) {
				return false
			}
		case "nsa":
			if !isNumOrStr(val) {
				arr, ok := val.([]any)
				if !ok || slices.ContainsFunc(arr, func(e any) bool { return !isNumOrStr(e) }) {
					return false
				}
			}
		case "O":
			if !checkXraySchema(val, target, depth+1) {
				return false
			}
		case "A", "A64":
			arr, ok := val.([]any)
			if !ok || (kind == "A64" && len(arr) > 64) || slices.ContainsFunc(arr, func(e any) bool { return !checkXraySchema(e, target, depth+1) }) {
				return false
			}
		case "AA":
			outer, ok := val.([]any)
			if !ok || slices.ContainsFunc(outer, func(row any) bool {
				inner, ok := row.([]any)
				return !ok || slices.ContainsFunc(inner, func(e any) bool { return !checkXraySchema(e, target, depth+1) })
			}) {
				return false
			}
		case "F":
			if arr, ok := val.([]any); ok {
				if slices.ContainsFunc(arr, func(e any) bool { return !checkXraySchema(e, target, depth+1) }) {
					return false
				}
			} else if !checkXraySchema(val, target, depth+1) {
				return false
			}
		case "S":
			arr, ok := val.([]any)
			if !ok || slices.ContainsFunc(arr, func(e any) bool { _, s := e.(string); return !s && !checkXraySchema(e, target, depth+1) }) {
				return false
			}
		case "L":
			lm, ok := val.(map[string]any)
			if !ok {
				return false
			}
			for lk, lv := range lm {
				if !isASCIIDigitKey(lk) || !checkXraySchema(lv, target, depth+1) {
					return false
				}
			}
		case "M":
			if !checkStrOrSliceMap(val) {
				return false
			}
		case "Ms":
			if !checkStrMap(val) {
				return false
			}
		case "E":
			if sm, ok := val.(map[string]any); !ok || len(sm) != 0 {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func validateAndProjectXrayConfig(raw map[string]any) (map[string]any, error) {
	if !checkXraySchema(raw, "top", 0) {
		return nil, ErrInvalidBackup
	}
	outboundsRaw, ok := raw["outbounds"].([]any)
	if !ok || len(outboundsRaw) == 0 || len(outboundsRaw) > 1024 {
		return nil, ErrInvalidBackup
	}
	for _, obRaw := range outboundsRaw {
		if !checkXraySchema(obRaw, "outbound", 0) {
			return nil, ErrInvalidBackup
		}
		ob := obRaw.(map[string]any)
		proto, ok := ob["protocol"].(string)
		if !ok {
			return nil, ErrInvalidBackup
		}
		if _, knownProto := xraySchemas["p_"+proto]; !knownProto {
			return nil, ErrInvalidBackup
		}
		if s, has := ob["settings"]; has && !checkXraySchema(s, "p_"+proto, 0) {
			return nil, ErrInvalidBackup
		}
	}
	for _, sk := range []string{"remarks", "name"} {
		if v, ok := raw[sk]; ok {
			s, ok := v.(string)
			if !ok || len(s) > 1024 || strings.IndexFunc(s, unicode.IsControl) >= 0 {
				return nil, ErrInvalidBackup
			}
		}
	}
	projected := make(map[string]any, len(raw))
	for k, v := range raw {
		projected[k] = v
	}
	return projected, nil
}
