package evt

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/auth"
	"github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/db"
	ec "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/evidencecredential"
)

func holderError(c *gin.Context, err error) {
	var state *pgconn.PgError
	if errors.As(err, &state) {
		if state.Code == "P0002" {
			c.JSON(404, gin.H{"error": "not_found"})
			return
		}
		if state.Code == "P0001" || state.Code == "23505" || state.Code == "23514" {
			c.JSON(409, gin.H{"error": "holder_binding_ineligible"})
			return
		}
	}
	if errors.Is(err, ec.ErrIneligible) {
		c.JSON(409, gin.H{"error": "holder_binding_ineligible"})
		return
	}
	c.JSON(503, gin.H{"error": "holder_binding_unavailable"})
}

func holderPrincipal(c *gin.Context) (string, string, bool) {
	c.Header("Cache-Control", "private, no-store")
	claims := auth.MustClaims(c)
	if claims == nil {
		return "", "", false
	}
	if !auth.HasRole(claims, auth.RoleRequestor) {
		c.JSON(403, gin.H{"error": "forbidden"})
		return "", "", false
	}
	request, err := uuid.Parse(c.Param("request_id"))
	if err != nil {
		c.JSON(404, gin.H{"error": "not_found"})
		return "", "", false
	}
	return claims.Sub, request.String(), true
}

func (h *CandidateHandlers) HolderChallenge(c *gin.Context) {
	principal, request, ok := holderPrincipal(c)
	if !ok {
		return
	}
	decoder := json.NewDecoder(http.MaxBytesReader(c.Writer, c.Request.Body, 1024))
	decoder.DisallowUnknownFields()
	var empty *struct{}
	err := decoder.Decode(&empty)
	if (err != nil && err != io.EOF) || (err == nil && (empty == nil || decoder.Decode(&empty) != io.EOF)) {
		c.JSON(400, gin.H{"error": "invalid_body"})
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 10*time.Second)
	defer cancel()
	engine := db.IssuanceEngine{DB: h.DB}
	result, err := engine.HolderChallenge(ctx, principal, request)
	if err != nil {
		holderError(c, err)
		return
	}
	c.JSON(200, result)
}

func (h *CandidateHandlers) ConfirmHolder(c *gin.Context) {
	principal, request, ok := holderPrincipal(c)
	if !ok {
		return
	}
	var input struct {
		ChallengeID string         `json:"challengeId"`
		PublicJWK   map[string]any `json:"publicJwk"`
		Proof       string         `json:"proof"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(c.Writer, c.Request.Body, 32<<10))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&input) != nil || decoder.Decode(&struct{}{}) != io.EOF || input.Proof == "" || len(input.Proof) > 16<<10 {
		c.JSON(400, gin.H{"error": "invalid_body"})
		return
	}
	challenge, err := uuid.Parse(input.ChallengeID)
	if err != nil {
		c.JSON(400, gin.H{"error": "invalid_body"})
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 10*time.Second)
	defer cancel()
	engine := db.IssuanceEngine{DB: h.DB}
	if err := engine.ConfirmHolder(ctx, principal, request, challenge.String(), input.PublicJWK, input.Proof); err != nil {
		holderError(c, err)
		return
	}
	c.JSON(200, gin.H{"holderBinding": "CONFIRMED"})
}
