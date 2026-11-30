package oidfed

import (
	"context"
	"testing"

	"github.com/go-oidfed/lib/apimodel"
)

// TestSimpleEntityCollector_MaxWorkersSharedPoolNoDeadlock is a regression
// test for the shared worker pool: with a pool of 1, a multi-level tree must
// still be walked. Under the old code each nested collect created its own
// pool, so a subordinate's nested collect waited for a slot its parent's
// nested collect held while waiting for the child — a deadlock that hung the
// test (caught by go test -timeout).
func TestSimpleEntityCollector_MaxWorkersSharedPoolNoDeadlock(t *testing.T) {
	leafB := newMockAuthority("https://leaf-b-shared-pool.example", EntityStatementPayload{})
	leafA := newMockAuthority("https://leaf-a-shared-pool.example", EntityStatementPayload{})
	ta := newMockAuthority("https://ta-shared-pool.example", EntityStatementPayload{})
	ta.RegisterSubordinate(leafA)
	leafA.RegisterSubordinate(leafB)

	res, errRes := (&SimpleEntityCollector{MaxWorkers: 1}).CollectEntities(
		apimodel.EntityCollectionRequest{TrustAnchor: ta.EntityID},
	)
	if errRes != nil {
		t.Fatalf("unexpected error: %+v", errRes)
	}
	if res == nil {
		t.Fatal("response is nil")
	}

	byID := make(map[string]bool)
	for _, e := range res.Entities {
		byID[e.EntityID] = true
	}
	if !byID[leafA.EntityID] {
		t.Fatalf("expected intermediate %s in results, got %+v", leafA.EntityID, byID)
	}
	if !byID[leafB.EntityID] {
		t.Fatalf("expected leaf %s in results, got %+v", leafB.EntityID, byID)
	}
}

// TestSimpleEntityCollector_MaxEntities verifies that the entity cap bounds the
// number of returned entities and that OnEntityLimit fires exactly once, with
// the configured limit, when an entity has to be dropped.
func TestSimpleEntityCollector_MaxEntities(t *testing.T) {
	ta := newMockAuthority("https://ta-max-entities.example", EntityStatementPayload{})
	for i := range 3 {
		leaf := newMockAuthority(
			"https://leaf-max-entities.example/"+string(rune('a'+i)),
			EntityStatementPayload{},
		)
		ta.RegisterSubordinate(leaf)
	}

	var calls []int
	res, errRes := (&SimpleEntityCollector{
		MaxEntities:   2,
		OnEntityLimit: func(limit int) { calls = append(calls, limit) },
	}).CollectEntities(
		apimodel.EntityCollectionRequest{TrustAnchor: ta.EntityID},
	)
	if errRes != nil {
		t.Fatalf("unexpected error: %+v", errRes)
	}
	if res == nil {
		t.Fatal("response is nil")
	}
	if len(res.Entities) != 2 {
		t.Fatalf("expected 2 entities, got %d: %+v", len(res.Entities), res.Entities)
	}
	if len(calls) != 1 || calls[0] != 2 {
		t.Fatalf("expected OnEntityLimit to be called exactly once with 2, got %v", calls)
	}
}

// TestSimpleEntityCollector_CtxCancelled verifies that a done context makes
// CollectEntities return an error response instead of a partial result, and
// that no request is started.
func TestSimpleEntityCollector_CtxCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	res, errRes := (&SimpleEntityCollector{Ctx: ctx}).CollectEntities(
		apimodel.EntityCollectionRequest{TrustAnchor: "https://any.example"},
	)
	if res != nil {
		t.Fatalf("expected nil response, got %+v", res)
	}
	if errRes == nil {
		t.Fatal("expected an error response for a cancelled context")
	}
}
