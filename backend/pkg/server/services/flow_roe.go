package services

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"time"

	"pentagi/pkg/database"
	"pentagi/pkg/scope"
	"pentagi/pkg/server/logger"
	"pentagi/pkg/server/models"
	"pentagi/pkg/server/response"

	"github.com/gin-gonic/gin"
	"github.com/jinzhu/gorm"
)

// flowRoEResponse is the API view of a flow's Rules of Engagement: every
// immutable version plus the version currently in force, if any.
type flowRoEResponse struct {
	FlowID   int64             `json:"flow_id"`
	Versions []scope.StoredRoE `json:"versions"`
	Active   *scope.StoredRoE  `json:"active,omitempty"`
}

// roeRequest is the create payload. WindowHours is a convenience: when
// starts_at/ends_at are omitted, the window is [now, now+window_hours].
type roeRequest struct {
	scope.RoE
	WindowHours int `json:"window_hours,omitempty"`
}

// parseRoERequest validates a create payload and stamps the window.
// Pure logic, unit-tested without a database.
func parseRoERequest(body []byte, now time.Time) (*scope.RoE, error) {
	var req roeRequest
	if err := json.Unmarshal(body, &req); err != nil {
		return nil, err
	}
	roe := req.RoE
	if roe.StartsAt.IsZero() && roe.EndsAt.IsZero() {
		hours := req.WindowHours
		if hours <= 0 {
			hours = 24
		}
		roe.StartsAt = now
		roe.EndsAt = now.Add(time.Duration(hours) * time.Hour)
	}
	if err := roe.Validate(); err != nil {
		return nil, err
	}
	return &roe, nil
}

// flowAccessible reports whether the caller may see/touch this flow,
// mirroring GetFlow's permission scope.
func (s *FlowService) flowAccessible(c *gin.Context, flowID uint64) bool {
	uid := c.GetUint64("uid")
	privs := c.GetStringSlice("prm")
	var scopeFn func(db *gorm.DB) *gorm.DB
	switch {
	case slices.Contains(privs, "flows.admin"):
		scopeFn = func(db *gorm.DB) *gorm.DB { return db.Where("id = ?", flowID) }
	case slices.Contains(privs, "flows.view"):
		scopeFn = func(db *gorm.DB) *gorm.DB {
			return db.Where("id = ? AND user_id = ?", flowID, uid)
		}
	default:
		return false
	}
	var flow models.Flow
	return s.db.Model(&flow).Scopes(scopeFn).Take(&flow).Error == nil
}

func (s *FlowService) listStoredRoE(c *gin.Context, flowID int64) ([]scope.StoredRoE, error) {
	rows, err := s.q.ListFlowRoEVersions(c.Request.Context(), flowID)
	if err != nil {
		return nil, err
	}
	versions := make([]scope.StoredRoE, 0, len(rows))
	for _, row := range rows {
		roe, err := scope.Decode(row.Roe)
		if err != nil {
			// Corrupt stored scope fails closed, never silently skipped.
			return nil, err
		}
		versions = append(versions, scope.StoredRoE{
			FlowID:    row.FlowID,
			Version:   int(row.Version),
			RoE:       *roe,
			CreatedBy: row.CreatedBy,
			CreatedAt: row.CreatedAt,
		})
	}
	return versions, nil
}

// GetFlowRoE returns every RoE version for a flow and the active one.
// @Summary Retrieve flow Rules of Engagement
// @Tags Flows
// @Produce json
// @Security BearerAuth
// @Param flowID path int true "flow id" minimum(0)
// @Success 200 {object} response.successResp{data=flowRoEResponse}
// @Router /flows/{flowID}/roe [get]
func (s *FlowService) GetFlowRoE(c *gin.Context) {
	flowID, err := strconv.ParseUint(c.Param("flowID"), 10, 64)
	if err != nil {
		response.Error(c, response.ErrFlowsInvalidRequest, err)
		return
	}
	if !s.flowAccessible(c, flowID) {
		response.Error(c, response.ErrFlowsNotFound, errors.New("flow not found"))
		return
	}
	versions, err := s.listStoredRoE(c, int64(flowID))
	if err != nil {
		logger.FromContext(c).WithError(err).Errorf("error listing flow RoE")
		response.Error(c, response.ErrInternal, err)
		return
	}
	resp := flowRoEResponse{FlowID: int64(flowID), Versions: versions}
	if active, err := scope.SelectActive(versions, time.Now()); err == nil {
		resp.Active = active
	}
	response.Success(c, http.StatusOK, resp)
}

// CreateFlowRoE stores a new immutable RoE version for a flow. The scope
// gate picks it up from the database; invalid scope is refused, never
// persisted as a boundary.
// @Summary Create a new flow Rules of Engagement version
// @Tags Flows
// @Accept json
// @Produce json
// @Security BearerAuth
// @Param flowID path int true "flow id" minimum(0)
// @Success 201 {object} response.successResp{data=flowRoEResponse}
// @Router /flows/{flowID}/roe [post]
func (s *FlowService) CreateFlowRoE(c *gin.Context) {
	flowID, err := strconv.ParseUint(c.Param("flowID"), 10, 64)
	if err != nil {
		response.Error(c, response.ErrFlowsInvalidRequest, err)
		return
	}
	if !s.flowAccessible(c, flowID) {
		response.Error(c, response.ErrFlowsNotFound, errors.New("flow not found"))
		return
	}
	body, err := c.GetRawData()
	if err != nil {
		response.Error(c, response.ErrFlowsInvalidRequest, err)
		return
	}
	now := time.Now()
	roe, err := parseRoERequest(body, now)
	if err != nil {
		response.Error(c, response.ErrFlowsInvalidRequest, err)
		return
	}
	existing, err := s.listStoredRoE(c, int64(flowID))
	if err != nil {
		logger.FromContext(c).WithError(err).Errorf("error listing flow RoE")
		response.Error(c, response.ErrInternal, err)
		return
	}
	roe.Version = scope.NextVersion(existing)
	encoded, err := scope.Encode(roe)
	if err != nil {
		response.Error(c, response.ErrFlowsInvalidRequest, err)
		return
	}
	row, err := s.q.CreateFlowRoE(c.Request.Context(), database.CreateFlowRoEParams{
		FlowID:    int64(flowID),
		Version:   int32(roe.Version),
		Roe:       encoded,
		CreatedBy: int64(c.GetUint64("uid")),
	})
	if err != nil {
		logger.FromContext(c).WithError(err).Errorf("error creating flow RoE")
		response.Error(c, response.ErrInternal, err)
		return
	}
	stored := scope.StoredRoE{
		FlowID: row.FlowID, Version: int(row.Version), RoE: *roe,
		CreatedBy: row.CreatedBy, CreatedAt: row.CreatedAt,
	}
	response.Success(c, http.StatusCreated, flowRoEResponse{
		FlowID: int64(flowID), Versions: append([]scope.StoredRoE{stored}, existing...), Active: &stored,
	})
}
