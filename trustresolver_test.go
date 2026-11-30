package oidfed

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jarcoal/httpmock"

	"github.com/go-oidfed/lib/internal"
	libhttp "github.com/go-oidfed/lib/internal/http"
	"github.com/go-oidfed/lib/oidfedconst"
	"github.com/go-oidfed/lib/unixtime"
)

func setup() {
	httpmock.Activate()
	httpmock.ActivateNonDefault(libhttp.Do().GetClient())
	internal.EnableDebugLogging()
	// cache.UseRedisCache(&redis.Options{Addr: "localhost:6379"})
}

func TestMain(m *testing.M) {
	setup()
	code := m.Run()
	// Ensure httpmock is properly deactivated and registry reset after all tests
	httpmock.DeactivateAndReset()
	os.Exit(code)
}

func TestTrustResolver_ResolveToValidChains(t *testing.T) {
	tests := []struct {
		name           string
		resolver       TrustResolver
		expectedChains TrustChains
	}{
		{
			name: "empty starting entity",
			resolver: TrustResolver{
				TrustAnchors: func() TrustAnchors {
					tas := TrustAnchors{
						{EntityID: ta1.EntityID},
						{EntityID: ta2.EntityID},
					}
					tas[0].SetJWKS(ta1.data.JWKS)
					tas[1].SetJWKS(ta2.data.JWKS)
					return tas
				}(),
				StartingEntity: "",
			},
		},
		{
			name: "empty TAs",
			resolver: TrustResolver{
				TrustAnchors:   TrustAnchors{},
				StartingEntity: rp1.EntityID,
			},
		},
		{
			name: "rp1: ta1",
			resolver: TrustResolver{
				TrustAnchors: func() TrustAnchors {
					tas := TrustAnchors{{EntityID: ta1.EntityID}}
					tas[0].SetJWKS(ta1.data.JWKS)
					return tas
				}(),
				StartingEntity: rp1.EntityID,
			},
			expectedChains: ta1Chains,
		},
		{
			name: "cached rp1: ta1",
			resolver: TrustResolver{
				TrustAnchors: func() TrustAnchors {
					tas := TrustAnchors{{EntityID: ta1.EntityID}}
					tas[0].SetJWKS(ta1.data.JWKS)
					return tas
				}(),
				StartingEntity: rp1.EntityID,
			},
			expectedChains: ta1Chains,
		},
		{
			name: "rp1: ta2",
			resolver: TrustResolver{
				TrustAnchors: func() TrustAnchors {
					tas := TrustAnchors{{EntityID: ta2.EntityID}}
					tas[0].SetJWKS(ta2.data.JWKS)
					return tas
				}(),
				StartingEntity: rp1.EntityID,
			},
			expectedChains: ta2Chains,
		},
		{
			name: "rp1: ta1,ta2",
			resolver: TrustResolver{
				TrustAnchors: func() TrustAnchors {
					tas := TrustAnchors{
						{EntityID: ta1.EntityID},
						{EntityID: ta2.EntityID},
					}
					tas[0].SetJWKS(ta1.data.JWKS)
					tas[1].SetJWKS(ta2.data.JWKS)
					return tas
				}(),
				StartingEntity: rp1.EntityID,
			},
			expectedChains: allChains,
		},
		{
			name: "proxy: ta1",
			resolver: TrustResolver{
				TrustAnchors: func() TrustAnchors {
					tas := TrustAnchors{{EntityID: ta1.EntityID}}
					tas[0].SetJWKS(ta1.data.JWKS)
					return tas
				}(),
				StartingEntity: proxy.EntityID,
			},
			expectedChains: allProxyChains,
		},
		{
			name: "constraints: pathlen 1: op2",
			resolver: TrustResolver{
				TrustAnchors: func() TrustAnchors {
					tas := TrustAnchors{{EntityID: taConstraintsPathLen.EntityID}}
					tas[0].SetJWKS(taConstraintsPathLen.data.JWKS)
					return tas
				}(),
				StartingEntity: op2.EntityID,
			},
			expectedChains: TrustChains{
				chainOP2IA2TACPL,
			},
		},
		{
			name: "constraints: pathlen 1: op1",
			resolver: TrustResolver{
				TrustAnchors: func() TrustAnchors {
					tas := TrustAnchors{{EntityID: taConstraintsPathLen.EntityID}}
					tas[0].SetJWKS(taConstraintsPathLen.data.JWKS)
					return tas
				}(),
				StartingEntity: op1.EntityID,
			},
			expectedChains: TrustChains{
				chainOP1IA2TACPL,
			},
		},
		{
			name: "constraints: pathlen 1: op3",
			resolver: TrustResolver{
				TrustAnchors: func() TrustAnchors {
					tas := TrustAnchors{{EntityID: taConstraintsPathLen.EntityID}}
					tas[0].SetJWKS(taConstraintsPathLen.data.JWKS)
					return tas
				}(),
				StartingEntity: op3.EntityID,
			},
			expectedChains: nil,
		},
		{
			name: "constraints: entity_type op: op2",
			resolver: TrustResolver{
				TrustAnchors: func() TrustAnchors {
					tas := TrustAnchors{{EntityID: taConstraintsEntityTypes.EntityID}}
					tas[0].SetJWKS(taConstraintsEntityTypes.data.JWKS)
					return tas
				}(),
				StartingEntity: op2.EntityID,
			},
			expectedChains: TrustChains{
				chainOP2IA2TACET,
			},
		},
		{
			name: "constraints: entity_type op: rp1",
			resolver: TrustResolver{
				TrustAnchors: func() TrustAnchors {
					tas := TrustAnchors{{EntityID: taConstraintsEntityTypes.EntityID}}
					tas[0].SetJWKS(taConstraintsEntityTypes.data.JWKS)
					return tas
				}(),
				StartingEntity: rp1.EntityID,
			},
			expectedChains: nil,
		},
		{
			name: "constraints: naming: op2",
			resolver: TrustResolver{
				TrustAnchors: func() TrustAnchors {
					tas := TrustAnchors{{EntityID: taConstraintsNaming.EntityID}}
					tas[0].SetJWKS(taConstraintsNaming.data.JWKS)
					return tas
				}(),
				StartingEntity: op2.EntityID,
			},
			expectedChains: nil,
		},
		{
			name: "constraints: naming: op3",
			resolver: TrustResolver{
				TrustAnchors: func() TrustAnchors {
					tas := TrustAnchors{{EntityID: taConstraintsNaming.EntityID}}
					tas[0].SetJWKS(taConstraintsNaming.data.JWKS)
					return tas
				}(),
				StartingEntity: op3.EntityID,
			},
			expectedChains: TrustChains{
				chainOP3IA1IA2TACN,
			},
		},
		{
			name: "constraints: naming: op1",
			resolver: TrustResolver{
				TrustAnchors: func() TrustAnchors {
					tas := TrustAnchors{{EntityID: taConstraintsNaming.EntityID}}
					tas[0].SetJWKS(taConstraintsNaming.data.JWKS)
					return tas
				}(),
				StartingEntity: op1.EntityID,
			},
			expectedChains: TrustChains{
				chainOP1IA2TACN,
				chainOP1IA1IA2TACN,
			},
		},
		{
			name: "constraints: naming: proxy",
			resolver: TrustResolver{
				TrustAnchors: func() TrustAnchors {
					tas := TrustAnchors{{EntityID: taConstraintsNaming.EntityID}}
					tas[0].SetJWKS(taConstraintsNaming.data.JWKS)
					return tas
				}(),
				StartingEntity: proxy.EntityID,
			},
			expectedChains: nil,
		},
	}
	for _, test := range tests {
		t.Run(
			test.name, func(t *testing.T) {
				chains := test.resolver.ResolveToValidChains()
				if !compareTrustChains(chains, test.expectedChains) {
					t.Log("resolved TrustChains are not what we expected")
					t.Log("Resolved:")
					for i, chain := range chains {
						t.Logf("BEGIN CHAIN %d\n", i)
						for _, c := range chain {
							t.Logf("%s -> %s\n", c.Issuer, c.Subject)
						}
						t.Logf("END CHAIN %d\n", i)
						t.Log()
					}
					t.Log("Expected:")
					for i, chain := range test.expectedChains {
						t.Logf("BEGIN CHAIN %d\n", i)
						for _, c := range chain {
							t.Logf("%s -> %s\n", c.Issuer, c.Subject)
						}
						t.Logf("END CHAIN %d\n", i)
						t.Log()
					}
					t.FailNow()
				}
			},
		)
	}
}

func TestTrustResolver_ResolveWithType(t *testing.T) {
	tests := []struct {
		name             string
		resolver         TrustResolver
		includedMetadata []string
	}{
		{
			name: "proxy: ta1",
			resolver: TrustResolver{
				TrustAnchors: func() TrustAnchors {
					tas := TrustAnchors{{EntityID: ta1.EntityID}}
					tas[0].SetJWKS(ta1.data.JWKS)
					return tas
				}(),
				StartingEntity: proxy.EntityID,
			},
			includedMetadata: []string{
				"federation_entity",
				"openid_provider",
				"openid_relying_party",
			},
		},
		{
			name: "proxy as op: ta1",
			resolver: TrustResolver{
				TrustAnchors: func() TrustAnchors {
					tas := TrustAnchors{{EntityID: ta1.EntityID}}
					tas[0].SetJWKS(ta1.data.JWKS)
					return tas
				}(),
				StartingEntity: proxy.EntityID,
				Types:          []string{"openid_provider"},
			},
			includedMetadata: []string{"openid_provider"},
		},
		{
			name: "proxy as rp: ta1",
			resolver: TrustResolver{
				TrustAnchors: func() TrustAnchors {
					tas := TrustAnchors{{EntityID: ta1.EntityID}}
					tas[0].SetJWKS(ta1.data.JWKS)
					return tas
				}(),
				StartingEntity: proxy.EntityID,
				Types:          []string{"openid_relying_party"},
			},
			includedMetadata: []string{"openid_relying_party"},
		},
		{
			name: "proxy as op_rp: ta1",
			resolver: TrustResolver{
				TrustAnchors: func() TrustAnchors {
					tas := TrustAnchors{{EntityID: ta1.EntityID}}
					tas[0].SetJWKS(ta1.data.JWKS)
					return tas
				}(),
				StartingEntity: proxy.EntityID,
				Types: []string{
					"openid_provider",
					"openid_relying_party",
				},
			},
			includedMetadata: []string{
				"openid_provider",
				"openid_relying_party",
			},
		},
	}
	for _, test := range tests {
		t.Run(
			test.name, func(t *testing.T) {
				chains := test.resolver.ResolveToValidChains()
				if len(chains) == 0 {
					t.Fatal("no valid trust chain found")
				}
				for _, c := range chains {
					m, err := c.Metadata()
					if err != nil {
						t.Fatal(err)
					}
					fmt.Printf("%+v\n", m)

					val := reflect.ValueOf(m).Elem()
					typ := val.Type()
					for i := 0; i < val.NumField(); i++ {
						field := val.Field(i)
						fieldType := typ.Field(i)
						tag := fieldType.Tag.Get("json")

						// Handle the case where the tag includes ",omitempty" or other options
						tagParts := strings.Split(tag, ",")
						baseTag := tagParts[0]
						if baseTag == "" {
							// If no json tag is present, use the field name as the tag
							baseTag = fieldType.Name
						}

						if slices.Contains(test.includedMetadata, baseTag) {
							if field.IsZero() {
								t.Errorf("field %s is missing in metadata", baseTag)
							}
						} else {
							if !field.IsZero() {
								t.Errorf("field %s is not null in metadata", baseTag)
							}
						}
					}
				}
			},
		)
	}
}

func cacheStatementFor(subID, issID string, issuedAgo, expiresIn time.Duration) *EntityStatement {
	now := time.Now()
	stmt := &EntityStatement{}
	stmt.IssuedAt = unixtime.Unixtime{Time: now.Add(-issuedAgo)}
	stmt.ExpiresAt = unixtime.Unixtime{Time: now.Add(expiresIn)}
	entityStmtCacheSet(subID, issID, stmt)
	return stmt
}

func graceFetchURL(entityID string) string {
	return strings.TrimSuffix(entityID, "/") + oidfedconst.FederationSuffix
}

// TestTrustResolver_GraceRefreshElapsedFraction verifies the grace-refresh
// condition uses the elapsed fraction of the statement's lifetime (as
// documented) rather than the remaining fraction, and that a statement within
// the grace period but with too little elapsed lifetime is not refreshed.
func TestTrustResolver_GraceRefreshElapsedFraction(t *testing.T) {
	const entityID = "https://grace-fraction.example"
	url := graceFetchURL(entityID)

	var hits atomic.Int32
	httpmock.RegisterResponder("GET", url, func(*http.Request) (*http.Response, error) {
		hits.Add(1)
		return httpmock.NewStringResponse(500, ""), nil
	})

	t.Run("near expiry with enough elapsed lifetime refreshes", func(t *testing.T) {
		hits.Store(0)
		// total lifetime 1h, 50 min elapsed -> 83% elapsed, 10 min remaining
		// (within the 1h grace period) -> must refresh.
		cacheStatementFor(entityID, entityID, 50*time.Minute, 10*time.Minute)

		if _, err := GetEntityConfigurationCtx(context.Background(), entityID); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		deadline := time.Now().Add(500 * time.Millisecond)
		for hits.Load() == 0 && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if got := hits.Load(); got == 0 {
			t.Fatalf("expected background refresh for near-expiry statement, got %d hits", got)
		}
	})

	t.Run("within grace but too little elapsed does not refresh", func(t *testing.T) {
		hits.Store(0)
		// total lifetime 1h, 20 min elapsed -> 33% elapsed (< 50% factor),
		// 40 min remaining (within the 1h grace period) -> must NOT refresh.
		cacheStatementFor(entityID, entityID, 20*time.Minute, 40*time.Minute)

		if _, err := GetEntityConfigurationCtx(context.Background(), entityID); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		time.Sleep(200 * time.Millisecond)
		if got := hits.Load(); got != 0 {
			t.Fatalf("expected no refresh for young statement, got %d hits", got)
		}
	})
}

// TestTrustResolver_GraceRefreshSingleflight verifies that concurrent cache
// hits on the same statement start at most one background refresh at a time.
func TestTrustResolver_GraceRefreshSingleflight(t *testing.T) {
	const entityID = "https://grace-singleflight.example"
	url := graceFetchURL(entityID)

	release := make(chan struct{})
	var hits atomic.Int32
	httpmock.RegisterResponder("GET", url, func(*http.Request) (*http.Response, error) {
		hits.Add(1)
		<-release // hold the refresh in flight
		return httpmock.NewStringResponse(500, ""), nil
	})

	// total lifetime 2h, 100 min elapsed -> 83% elapsed, 20 min remaining.
	cacheStatementFor(entityID, entityID, 100*time.Minute, 20*time.Minute)

	const concurrency = 8
	var wg sync.WaitGroup
	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = GetEntityConfigurationCtx(context.Background(), entityID)
		}()
	}
	wg.Wait()

	close(release)

	// Give the (deduplicated) single refresh a moment to register its hit.
	deadline := time.Now().Add(500 * time.Millisecond)
	for hits.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("expected exactly 1 background refresh across %d concurrent hits, got %d", concurrency, got)
	}
}
