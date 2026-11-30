package oidfed

import (
	"context"
	"encoding/json"
	"fmt"
	nethttp "net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/go-querystring/query"
	"github.com/lithammer/fuzzysearch/fuzzy"
	"github.com/pkg/errors"
	"github.com/scylladb/go-set/strset"
	"github.com/zachmann/go-utils/sliceutils"

	"github.com/go-oidfed/lib/apimodel"
	"github.com/go-oidfed/lib/cache"
	"github.com/go-oidfed/lib/internal"
	"github.com/go-oidfed/lib/internal/http"
	"github.com/go-oidfed/lib/internal/utils"
	"github.com/go-oidfed/lib/oidfedconst"
	"github.com/go-oidfed/lib/unixtime"
)

const defaultSubordinateListingCacheTime = time.Hour

// EntityCollectionResponse is a type describing the response of an entity
// collection request
type EntityCollectionResponse struct {
	Entities    []*CollectedEntity `json:"entities"`
	Next        string             `json:"next,omitempty"`
	LastUpdated *unixtime.Unixtime `json:"last_updated,omitempty"`
	Extra       map[string]any     `json:"-"`
}

// CollectedEntity is a type describing a single collected entity
type CollectedEntity struct {
	EntityID    string         `json:"entity_id"`
	TrustMarks  TrustMarkInfos `json:"trust_marks,omitempty"`
	metadata    *Metadata
	EntityTypes []string                  `json:"entity_types,omitempty"`
	EntityInfos map[string]EntityTypeInfo `json:"entity_infos,omitempty"`
	Extra       map[string]any            `json:"-"`
}

type EntityTypeInfo struct {
	DisplayName    string         `json:"display_name,omitempty"`
	Description    string         `json:"description,omitempty"`
	Keywords       []string       `json:"keywords,omitempty"`
	LogoURI        string         `json:"logo_uri,omitempty"`
	PolicyURI      string         `json:"policy_uri,omitempty"`
	InformationURI string         `json:"information_uri,omitempty"`
	Extra          map[string]any `json:"-"`
}

// setEntityTypeInfoField sets a field in EntityTypeInfo	 by matching the JSON tag.
// Falls back to Extra if the field is not found or not assignable.
func (e *CollectedEntity) setEntityTypeInfoField(
	entityType, jsonTag string, value any,
) error {
	if e.EntityInfos == nil {
		e.EntityInfos = make(map[string]EntityTypeInfo)
	}

	uiInfo := e.EntityInfos[entityType]
	uiInfoValue := reflect.ValueOf(&uiInfo).Elem()
	uiInfoType := uiInfoValue.Type()

	fieldFound := false

	for i := 0; i < uiInfoType.NumField(); i++ {
		structField := uiInfoType.Field(i)
		tag := structField.Tag.Get("json")
		tagName := tag
		if commaIdx := len(tag); commaIdx != -1 {
			tagName = tag[:commaIdx]
		}

		if tagName == jsonTag {
			fieldValue := uiInfoValue.Field(i)
			if fieldValue.CanSet() {
				val := reflect.ValueOf(value)
				if !val.Type().AssignableTo(fieldValue.Type()) {
					return fmt.Errorf(
						"cannot assign value of type %s to field %s of type %s", val.Type(), jsonTag, fieldValue.Type(),
					)
				}
				fieldValue.Set(val)
				fieldFound = true
				break
			}
		}
	}

	if !fieldFound {
		if uiInfo.Extra == nil {
			uiInfo.Extra = make(map[string]any)
		}
		uiInfo.Extra[jsonTag] = value
	}

	e.EntityInfos[entityType] = uiInfo
	return nil
}

// MarshalJSON implements the json.Marshaler interface
func (e CollectedEntity) MarshalJSON() ([]byte, error) {
	type Alias CollectedEntity
	explicitFields, err := json.Marshal(Alias(e))
	if err != nil {
		return nil, errors.WithStack(err)
	}
	return extraMarshalHelper(explicitFields, e.Extra)
}

// UnmarshalJSON implements the json.Unmarshaler interface
func (e *CollectedEntity) UnmarshalJSON(data []byte) error {
	type Alias CollectedEntity
	ee := Alias(*e)

	extra, err := unmarshalWithExtra(data, &ee)
	if err != nil {
		return errors.WithStack(err)
	}
	ee.Extra = extra
	*e = CollectedEntity(ee)
	return nil
}

// MarshalJSON implements the json.Marshaler interface
func (i EntityTypeInfo) MarshalJSON() ([]byte, error) {
	type Alias EntityTypeInfo
	explicitFields, err := json.Marshal(Alias(i))
	if err != nil {
		return nil, errors.WithStack(err)
	}
	return extraMarshalHelper(explicitFields, i.Extra)
}

// UnmarshalJSON implements the json.Unmarshaler interface
func (i *EntityTypeInfo) UnmarshalJSON(data []byte) error {
	type Alias EntityTypeInfo
	ii := Alias(*i)

	extra, err := unmarshalWithExtra(data, &ii)
	if err != nil {
		return errors.WithStack(err)
	}
	ii.Extra = extra
	*i = EntityTypeInfo(ii)
	return nil
}

// EntityCollector is an interface that discovers / collects Entities in a
// federation
type EntityCollector interface {
	CollectEntities(req apimodel.EntityCollectionRequest) (*EntityCollectionResponse, *ErrorResponse)
}

// SimpleEntityCollector is an EntityCollector that collects entities in a
// federation
type SimpleEntityCollector struct {
	visitedEntities *mutexedStrSet

	// DisableSubordinateCollectionEndpoints disables the discovery fast path
	// that consults a subordinate's published federation_collection_endpoint to
	// enumerate its whole subtree instead of recursively descending its
	// federation_list_endpoint. The fast path is enabled by default (zero
	// value); set this to true to force the classic recursive list traversal.
	DisableSubordinateCollectionEndpoints bool

	// Ctx, when non-nil, is the context the whole collection runs under. Once it
	// is done no further request is started and CollectEntities returns an error
	// response instead of a partial result. Zero value (nil) runs against
	// context.Background().
	Ctx context.Context

	// MaxWorkers bounds how many collection requests are in flight at once across
	// the whole tree, including subordinate collections. The pool is shared, so a
	// pool of 1 is safe: no nested collection waits for a slot its parent holds.
	// Zero value keeps today's default (128).
	MaxWorkers int

	// MaxEntities caps the number of unique entities returned; subordinates past
	// the cap are neither fetched nor walked. Zero value means no cap.
	MaxEntities int

	// OnEntityLimit, if non-nil, is called exactly once with the configured
	// MaxEntities the first time an entity has to be dropped because the cap was
	// reached. It may be called concurrently.
	OnEntityLimit func(limit int)

	// OnListError, if non-nil, is called with every error the collector meets
	// while reading an authority's federation_list_endpoint or a
	// subordinate's federation_collection_endpoint, in addition to the log
	// line. It lets a caller tell an authority that does not publish its
	// members from one that has none. A refusal (HTTP 401 or 403, or an
	// endpoint that requires client authentication the library cannot supply)
	// is reported as a *ListRefusedError. It may be called concurrently.
	OnListError func(authority string, err error)
}

// ListRefusedError reports that an authority refused a list or collection
// request: its endpoint answered 401 or 403, or its
// federation_list_endpoint_auth_methods require client authentication that
// is not configured (Status is 0 then).
type ListRefusedError struct {
	Authority string
	Status    int
}

// Error implements the error interface
func (e *ListRefusedError) Error() string {
	if e.Status == 0 {
		return "list endpoint of " + e.Authority + " requires client authentication"
	}
	return "list endpoint of " + e.Authority + " refused the request: HTTP " + strconv.Itoa(e.Status)
}

func (d *SimpleEntityCollector) reportListError(authority string, err error) {
	if d.OnListError != nil {
		d.OnListError(authority, err)
	}
}

// listAuthUnsatisfiable reports whether the list endpoint's required
// authentication cannot be met: its federation_list_endpoint_auth_methods
// omits "none", and no configured client authentication can satisfy it (the
// library can only do private_key_jwt, via DefaultClientAuth). When it
// returns true the caller should report a *ListRefusedError with Status 0,
// because the fetch is refused before any request is sent — an unauthenticated
// GET would only draw a 401. It returns false when no auth is required at all
// (empty methods, or "none" advertised), or when private_key_jwt is advertised
// and DefaultClientAuth is set, in which case an authenticated request is
// attempted and its outcome reported from the actual response.
func listAuthUnsatisfiable(authMethods []string) bool {
	if len(authMethods) == 0 || slices.Contains(authMethods, "none") {
		return false
	}
	return !(advertisesPrivateKeyJWT(authMethods) && DefaultClientAuth != nil)
}

type mutexedStrSet struct {
	set   *strset.Set
	mutex sync.RWMutex
}

// Add marks s as visited and reports whether it was newly added (the
// caller should process it); it returns false if s was already visited.
func (ms *mutexedStrSet) Add(s string) bool {
	ms.mutex.Lock()
	defer ms.mutex.Unlock()
	if ms.set.Has(s) {
		return false
	}
	ms.set.Add(s)
	return true
}

func newMutexedStrSet() *mutexedStrSet {
	return &mutexedStrSet{
		set: strset.New(),
	}
}

// SimpleOPCollector is an EntityCollector that uses the
// SimpleEntityCollector to collect OPs in a federation
type SimpleOPCollector struct{}

// CollectEntities implements the EntityCollector interface
func (*SimpleOPCollector) CollectEntities(req apimodel.EntityCollectionRequest) (
	*EntityCollectionResponse, *ErrorResponse,
) {
	req.EntityTypes = []string{"openid_provider"}
	return (&SimpleEntityCollector{}).CollectEntities(req)
}

// VerifiedChainsEntityCollector is an EntityCollector that compared to
// SimpleEntityCollector additionally verifies that there
// is a valid TrustChain between the entity and one of the specified trust
// anchors
type VerifiedChainsEntityCollector struct{}

// EntityCollectionFilter is an interface to filter discovered entities
type EntityCollectionFilter interface {
	Filter(*CollectedEntity) bool
}

type entityCollectionFilter struct {
	filter func(entity *CollectedEntity) bool
}

// Filter implements the EntityCollectionFilter interface
func (f entityCollectionFilter) Filter(entity *CollectedEntity) bool {
	return f.filter(entity)
}

// NewEntityCollectionFilter returns an EntityCollectionFilter for a filter func
func NewEntityCollectionFilter(filter func(entity *CollectedEntity) bool) EntityCollectionFilter {
	return entityCollectionFilter{filter: filter}
}

type filterableVerifiedChainsEntityCollector struct {
	Collector EntityCollector
	Filters   []EntityCollectionFilter
}

// FilterableVerifiedChainsEntityCollector is a type implementing
// EntityCollector
// that is able to filter the discovered OPs
// through a number of EntityCollectionFilter
type FilterableVerifiedChainsEntityCollector struct {
	Collector EntityCollector
	Filters   []EntityCollectionFilter
}

// CollectEntities implements the EntityCollector interface
func (d *SimpleEntityCollector) CollectEntities(req apimodel.EntityCollectionRequest) (
	*EntityCollectionResponse, *ErrorResponse,
) {
	d.visitedEntities = newMutexedStrSet()
	entities := d.collect(req, NewTrustAnchorsFromEntityIDs(req.TrustAnchor)...)
	ctx := d.Ctx
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, &ErrorResponse{
			Error:  ErrorTemporarilyUnavailable("entity collection cancelled: " + err.Error()),
			Status: nethttp.StatusServiceUnavailable,
		}
	}
	return &EntityCollectionResponse{Entities: entities}, nil
}

const maxCollectWorkers = 128

func (d *SimpleEntityCollector) collect(
	req apimodel.EntityCollectionRequest,
	authorities ...*TrustAnchor,
) []*CollectedEntity {
	entityIDs := make([]string, len(authorities))
	for i, ta := range authorities {
		entityIDs[i] = ta.EntityID
	}
	internal.Logf("Discovery: Discovering Entities for authorities: %+q", entityIDs)

	workers := maxCollectWorkers
	if d.MaxWorkers > 0 {
		workers = d.MaxWorkers
	}
	ctx := d.Ctx
	if ctx == nil {
		ctx = context.Background()
	}

	result := &collectorResult{
		seen:          make(map[string]bool),
		entityChan:    make(chan *CollectedEntity),
		doneChan:      make(chan struct{}),
		workerPool:    make(chan struct{}, workers),
		ctx:           ctx,
		maxEntities:   d.MaxEntities,
		onEntityLimit: d.OnEntityLimit,
	}

	// Start the collector goroutine
	go result.collectEntities()

	// Process authorities
	for _, authority := range authorities {
		result.processAuthority(authority, req, d)
	}

	// Wait for completion
	go func() {
		result.wg.Wait()
		close(result.entityChan)
	}()
	<-result.doneChan

	return result.entities
}

type matchMode string

const (
	MatchModeSubstringCaseInsensitive matchMode = "substring-case-insensitive"
	MatchModeSubstringCaseSensitive   matchMode = "substring-case-sensitive"
	MatchModeExactCaseSensitive       matchMode = "exact-case-sensitive"
	MatchModeExactCaseInsensitive     matchMode = "exact-case-insensitive"
	MatchModeFuzzy                    matchMode = "fuzzy"
)

// matchMultilingualDisplayName checks if any of the multilingual display names match the input string
// using the specified match mode. This function works with the multilingual display names map structure
// (map[string]map[string]string).
//
// Parameters:
// - input: The string to match against display names
// - multilingualNames: A map of entity types to maps of language tags to display names
// - mode: The matching mode to use (e.g., fuzzy, exact, substring)
//
// Returns:
// - true if any display name matches the input string, false otherwise
func matchMultilingualDisplayName(input string, multilingualNames map[string]map[string]string, mode matchMode) bool {
	// Collect all display names from all entity types and languages
	var allNames []string

	for _, langMap := range multilingualNames {
		for _, name := range langMap {
			if name != "" {
				allNames = append(allNames, name)
			}
		}
	}

	return matchWithMode(input, allNames, mode)
}

func matchWithMode(input string, names []string, mode matchMode) bool {
	switch mode {
	case MatchModeFuzzy:
		return len(fuzzy.FindNormalizedFold(input, names)) > 0
	case MatchModeExactCaseSensitive:
		return slices.Contains(names, input)
	case MatchModeExactCaseInsensitive:
		return slices.ContainsFunc(
			names, func(s string) bool {
				return strings.EqualFold(s, input)
			},
		)
	case MatchModeSubstringCaseSensitive:
		return slices.ContainsFunc(
			names, func(s string) bool {
				return strings.Contains(s, input)
			},
		)
	case MatchModeSubstringCaseInsensitive:
		return slices.ContainsFunc(
			names, func(s string) bool {
				return strings.Contains(strings.ToLower(s), strings.ToLower(input))
			},
		)
	default:
		return false
	}
}

// CollectEntities implements the EntityCollector interface
func (VerifiedChainsEntityCollector) CollectEntities(req apimodel.EntityCollectionRequest) (
	*EntityCollectionResponse, *ErrorResponse,
) {
	return FilterableVerifiedChainsEntityCollector{}.CollectEntities(req)
}

// CollectEntities implements the EntityCollector interface
func (d *filterableVerifiedChainsEntityCollector) CollectEntities(req apimodel.EntityCollectionRequest) (
	*EntityCollectionResponse, *ErrorResponse,
) {
	if d.Collector == nil {
		d.Collector = &SimpleEntityCollector{}
	}
	res, errRes := d.Collector.CollectEntities(req)
	if errRes != nil {
		return nil, errRes
	}
	var filteredEntities []*CollectedEntity
	for _, e := range res.Entities {
		var approved bool
		for _, f := range d.Filters {
			if approved = f.Filter(e); !approved {
				break
			}
		}
		if approved {
			filteredEntities = append(filteredEntities, e)
		}
	}
	res.Entities = filteredEntities
	return res, nil
}

// CollectEntities implements the EntityCollector interface
func (d FilterableVerifiedChainsEntityCollector) CollectEntities(req apimodel.EntityCollectionRequest) (
	*EntityCollectionResponse, *ErrorResponse,
) {
	discoverer := filterableVerifiedChainsEntityCollector{
		Collector: d.Collector,
		Filters: append(
			[]EntityCollectionFilter{
				EntityCollectionFilterVerifiedChains{
					TrustAnchors: NewTrustAnchorsFromEntityIDs(req.TrustAnchor),
				},
			}, d.Filters...,
		),
	}
	return discoverer.CollectEntities(req)
}

// EntityCollectionFilterVerifiedChains is an EntityCollectionFilter that
// filters the discovered OPs to the one that have a
// valid TrustChain to one of the specified TrustAnchors
type EntityCollectionFilterVerifiedChains struct {
	TrustAnchors TrustAnchors
}

// Filter implements the EntityCollectionFilter interface
func (f EntityCollectionFilterVerifiedChains) Filter(e *CollectedEntity) bool {
	confirmedValid, _ := DefaultMetadataResolver.ResolvePossible(
		apimodel.ResolveRequest{
			Subject:     e.EntityID,
			TrustAnchor: f.TrustAnchors.EntityIDs(),
		},
	)
	return confirmedValid
}

// fetchList obtains the subordinates listed by the list endpoint of the
// entity entityID.
func fetchList(listEndpoint, entityID string, fe ...*FederationEntityMetadata) ([]string, error) {
	if ids := subordinateListingCacheGet(listEndpoint); ids != nil {
		internal.Log("Discovery: Obtained listing response from cache")
		return ids, nil
	}
	var fePtr *FederationEntityMetadata
	if len(fe) > 0 {
		fePtr = fe[0]
	}
	ids, err := httpFetchList(listEndpoint, entityID, fePtr)
	if err != nil {
		return nil, err
	}
	internal.Log("Discovery: Obtained listing response from http")
	subordinateListingCacheSet(listEndpoint, ids)
	return ids, nil
}

func httpFetchList(listEndpoint, entityID string, fe *FederationEntityMetadata) ([]string, error) {
	var authMethods []string
	if fe != nil {
		authMethods = fe.FederationListEndpointAuthMethods
	}
	if listAuthUnsatisfiable(authMethods) {
		return nil, &ListRefusedError{Authority: entityID}
	}
	resp, errRes, err := httpFederationEndpointRequest(listEndpoint, entityID, nil, authMethods, fe, &[]string{})
	if err != nil {
		return nil, err
	}
	if errRes != nil {
		if errRes.Status == nethttp.StatusUnauthorized || errRes.Status == nethttp.StatusForbidden {
			return nil, &ListRefusedError{
				Authority: entityID,
				Status:    errRes.Status,
			}
		}
		return nil, errRes.Err()
	}
	// An error answer without an OpenID Federation error body (a reverse
	// proxy's plain-text 401, an HTML 502) leaves errRes nil; it must not be
	// read as an empty list.
	if resp != nil && resp.IsError() {
		status := resp.StatusCode()
		if status == nethttp.StatusUnauthorized || status == nethttp.StatusForbidden {
			return nil, &ListRefusedError{Authority: entityID, Status: status}
		}
		return nil, errors.Errorf("list endpoint of %s answered HTTP %d", entityID, status)
	}
	entities, ok := resp.Result().(*[]string)
	if !ok || entities == nil {
		return nil, errors.New("unexpected response type")
	}
	return *entities, nil
}

func getMetadataForCollectedEntity(e *CollectedEntity, trustAnchors []string) *Metadata {
	if e.metadata == nil {
		e.metadata, _ = DefaultMetadataResolver.Resolve(
			apimodel.ResolveRequest{
				Subject:     e.EntityID,
				TrustAnchor: trustAnchors,
			},
		)
	}
	return e.metadata
}

// EntityCollectionFilterOPSupportedGrantTypesIncludes returns an
// EntityCollectionFilter that filters to OPs that support the
// passed grant types
func EntityCollectionFilterOPSupportedGrantTypesIncludes(
	trustAnchorIDs []string, neededGrantTypes ...string,
) EntityCollectionFilter {
	return NewEntityCollectionFilter(
		func(e *CollectedEntity) bool {
			if e == nil {
				return false
			}
			metadata := getMetadataForCollectedEntity(e, trustAnchorIDs)
			if metadata == nil || metadata.OpenIDProvider == nil {
				return false
			}
			return utils.ReflectIsSubsetOf(neededGrantTypes, metadata.OpenIDProvider.GrantTypesSupported)
		},
	)
}

// EntityCollectionFilterOPSupportedScopesIncludes returns an
// EntityCollectionFilter that filters to OPs that support the passed
// scopes
func EntityCollectionFilterOPSupportedScopesIncludes(
	trustAnchorIDs []string,
	neededScopes ...string,
) EntityCollectionFilter {
	return NewEntityCollectionFilter(
		func(e *CollectedEntity) bool {
			if e == nil {
				return false
			}
			metadata := getMetadataForCollectedEntity(e, trustAnchorIDs)
			if metadata == nil || metadata.OpenIDProvider == nil {
				return false
			}
			return utils.ReflectIsSubsetOf(neededScopes, metadata.OpenIDProvider.ScopesSupported)
		},
	)
}

// EntityCollectionFilterOPSupportsExplicitRegistration returns an
// EntityCollectionFilter that filters to OPs that support explicit registration
func EntityCollectionFilterOPSupportsExplicitRegistration(
	trustAnchorIDs []string,
) EntityCollectionFilter {
	return NewEntityCollectionFilter(
		func(e *CollectedEntity) bool {
			if e == nil {
				return false
			}
			metadata := getMetadataForCollectedEntity(e, trustAnchorIDs)
			if metadata == nil || metadata.OpenIDProvider == nil {
				return false
			}
			return slices.Contains(
				metadata.OpenIDProvider.ClientRegistrationTypesSupported, oidfedconst.ClientRegistrationTypeExplicit,
			)
		},
	)
}

// EntityCollectionFilterOPSupportsAutomaticRegistration returns an
// EntityCollectionFilter that filters to OPs that support automatic
// registration
func EntityCollectionFilterOPSupportsAutomaticRegistration(
	trustAnchorIDs []string,
) EntityCollectionFilter {
	return NewEntityCollectionFilter(
		func(e *CollectedEntity) bool {
			if e == nil {
				return false
			}
			metadata := getMetadataForCollectedEntity(e, trustAnchorIDs)
			if metadata == nil || metadata.OpenIDProvider == nil {
				return false
			}
			return slices.Contains(
				metadata.OpenIDProvider.ClientRegistrationTypesSupported, oidfedconst.ClientRegistrationTypeAutomatic,
			)
		},
	)
}

// EntityCollectionFilterOPs returns an EntityCollectionFilter that filters to OPs
func EntityCollectionFilterOPs() EntityCollectionFilter {
	return NewEntityCollectionFilter(
		func(e *CollectedEntity) bool {
			if e == nil {
				return false
			}
			return slices.Contains(e.EntityTypes, "openid_provider")
		},
	)
}

func subordinateListingCacheSet(listingEndpoint string, ids []string) {
	if err := cache.Set(
		cache.Key(cache.KeySubordinateListing, listingEndpoint), ids,
		defaultSubordinateListingCacheTime,
	); err != nil {
		internal.Log(err)
	}
}

func subordinateListingCacheGet(listingEndpoint string) []string {
	var ids []string
	set, err := cache.Get(cache.Key(cache.KeySubordinateListing, listingEndpoint), &ids)
	if err != nil {
		internal.Log(err)
		return nil
	}
	if !set {
		return nil
	}
	return ids
}

// SimpleRemoteEntityCollector is an EntityCollector that utilizes a given EntityCollectionEndpoint
type SimpleRemoteEntityCollector struct {
	EntityCollectionEndpoint string
}

// CollectEntities queries a remote EntityCollectionEndpoint for the
// collected entities and implements the EntityCollector interface
func (c SimpleRemoteEntityCollector) CollectEntities(req apimodel.EntityCollectionRequest) (
	*EntityCollectionResponse, *ErrorResponse,
) {
	// Aggregate remote pages if the endpoint returns a paginated response.
	// Forward the request as-is (including limit if set) and do not expose
	// pagination upstream.
	currReq := req
	var combined []*CollectedEntity
	var lastUpdated *unixtime.Unixtime
	// Safety cap to avoid infinite loops in case of misbehaving endpoints.
	const maxPages = 10000
	pagesFetched := 0

	for pagesFetched < maxPages {
		params, err := query.Values(currReq)
		if err != nil {
			internal.Logf("Discovery: error while creating query parameters for entity collection request: %s", err)
			return nil, &ErrorResponse{
				Status: nethttp.StatusInternalServerError,
				Error:  ErrorServerError(err.Error()),
			}
		}

		var pageRes EntityCollectionResponse
		_, errRes, err := http.Get(
			c.EntityCollectionEndpoint, params,
			&pageRes,
		)
		if err != nil {
			internal.Logf("Discovery: error while fetching entity collection endpoint: %s", err)
			return nil, &ErrorResponse{
				Status: nethttp.StatusInternalServerError,
				Error:  ErrorServerError(err.Error()),
			}
		}
		if errRes != nil {
			internal.Logf("Discovery: error while fetching entity collection endpoint: %s", errRes.Err().Error())
			return nil, &ErrorResponse{
				Status: errRes.Status,
				Error: &Error{
					Error:            errRes.Error,
					ErrorDescription: errRes.ErrorDescription,
				},
			}
		}

		pagesFetched++
		lastUpdated = pageRes.LastUpdated

		// Append all fetched entities from this page
		if len(pageRes.Entities) > 0 {
			combined = append(combined, pageRes.Entities...)
		}

		if pageRes.Next == "" {
			break
		}
		// Advance to next page
		currReq.From = pageRes.Next
	}

	return &EntityCollectionResponse{
		Entities:    combined,
		LastUpdated: lastUpdated,
	}, nil
}

// SmartRemoteEntityCollector is an EntityCollector that uses remote
// entity collection endpoints.
// It will iterate through the entity collect endpoints of the
// given TrustAnchors and stop if one is successful,
// if no entity collection endpoint is successful,
// the SimpleEntityCollector is used
type SmartRemoteEntityCollector struct {
	TrustAnchors []string
}

// CollectEntities implements the EntityCollector interface
func (c SmartRemoteEntityCollector) CollectEntities(req apimodel.EntityCollectionRequest) (
	*EntityCollectionResponse, *ErrorResponse,
) {
	// construct a list of trust anchors to query; always start with the
	// trust anchor from the request
	trustAnchors := append([]string{req.TrustAnchor}, sliceutils.RemoveFromSlice(c.TrustAnchors, req.TrustAnchor)...)

	for _, tr := range trustAnchors {
		entityConfig, err := GetEntityConfiguration(tr)
		if err != nil {
			internal.Logf("Discovery: error while obtaining entity configuration: %v", err)
			continue
		}
		var entityCollectionEndpoint string
		if entityConfig != nil && entityConfig.Metadata != nil && entityConfig.Metadata.FederationEntity != nil {
			entityCollectionEndpoint = entityConfig.Metadata.FederationEntity.FederationCollectionEndpoint
		}
		if entityCollectionEndpoint == "" {
			continue
		}
		remoteCollector := SimpleRemoteEntityCollector{
			EntityCollectionEndpoint: entityCollectionEndpoint,
		}
		remoteRes, _ := remoteCollector.CollectEntities(req)
		if remoteRes == nil {
			continue
		}
		return remoteRes, nil
	}
	return (&SimpleEntityCollector{}).CollectEntities(req)
}
