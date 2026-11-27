// Package api is the HCG UEM HTTP API (v1). Handlers only translate HTTP to
// core.Service calls; every authorization decision is made in core.
//
// Headers:
//
//	Authorization: Bearer <HCG Connect access token>
//	HCG-UEM-Context: <authorization context from a device proof>  (admin mutations)
//	HCG-UEM-Organization: <HCG organisation UUID>                 (optional)
package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"net"
	"net/http"
	"strconv"
	"strings"

	c "github.com/f1r3srp3nt/hcg-uem/contracts/v1"
	"github.com/f1r3srp3nt/hcg-uem/internal/capabilities"
	"github.com/f1r3srp3nt/hcg-uem/internal/core"
)

// MaxBody bounds request bodies.
const MaxBody = 512 * 1024

// Server is the HTTP API.
type Server struct {
	svc        *core.Service
	console    fs.FS
	trustProxy bool
}

// New returns the API server. console may be nil.
func New(svc *core.Service, console fs.FS, trustProxyHeaders bool) *Server {
	return &Server{svc: svc, console: console, trustProxy: trustProxyHeaders}
}

// Handler returns the routed handler.
func (s *Server) Handler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /v1/health", s.health)
	m.HandleFunc("GET /v1/capabilities/platforms", s.platforms)

	m.HandleFunc("POST /v1/enrollment/challenges", s.enrollChallenge)
	m.HandleFunc("POST /v1/enrollment/requests", s.enroll)

	m.HandleFunc("POST /v1/device-auth/challenges", s.challenge)
	m.HandleFunc("GET /v1/device-auth/challenges/{id}", s.getChallenge)
	m.HandleFunc("POST /v1/device-auth/verify", s.verify)
	m.HandleFunc("POST /v1/contexts/introspect", s.introspect)

	m.HandleFunc("POST /v1/devices/self/status", s.ownStatus)
	m.HandleFunc("POST /v1/devices/self/posture", s.posture)
	m.HandleFunc("POST /v1/devices/self/credentials/rotate", s.rotate)
	m.HandleFunc("GET /v1/me/devices", s.myDevices)
	// Read-only device status (hcg.uem.device-status/1, DRAFT; disabled unless configured, never in production).
	m.HandleFunc("GET /v1/me/devices/{id}/device-status", s.ownerDeviceStatus)
	m.HandleFunc("POST /v1/devices/self/device-status", s.selfDeviceStatus)

	m.HandleFunc("GET /v1/admin/overview", s.overview)
	m.HandleFunc("GET /v1/admin/devices", s.listDevices)
	m.HandleFunc("GET /v1/admin/devices/{id}", s.getDevice)
	m.HandleFunc("POST /v1/admin/devices/{id}/transition", s.transition)
	m.HandleFunc("POST /v1/admin/devices/{id}/assignment", s.assign)
	m.HandleFunc("POST /v1/admin/devices/{id}/classification", s.classify)
	m.HandleFunc("POST /v1/admin/devices/{id}/permissions", s.permission)
	m.HandleFunc("POST /v1/admin/devices/{id}/credentials/{cred}", s.credential)
	m.HandleFunc("POST /v1/admin/devices/{id}/posture", s.confirmPosture)
	m.HandleFunc("POST /v1/admin/devices/{id}/recovery", s.recovery)
	m.HandleFunc("GET /v1/admin/enrollment-codes", s.listCodes)
	m.HandleFunc("POST /v1/admin/enrollment-codes", s.createCode)
	m.HandleFunc("DELETE /v1/admin/enrollment-codes/{id}", s.revokeCode)
	m.HandleFunc("GET /v1/admin/approvals", s.listApprovals)
	m.HandleFunc("POST /v1/admin/approvals/{id}/decision", s.decide)
	m.HandleFunc("GET /v1/admin/governance", s.governance)
	m.HandleFunc("POST /v1/admin/governance/proposals", s.propose)
	m.HandleFunc("GET /v1/admin/restrictions", s.listRestrictions)
	m.HandleFunc("POST /v1/admin/restrictions", s.activateRestriction)
	m.HandleFunc("POST /v1/admin/restrictions/{id}/lift", s.liftRestriction)
	m.HandleFunc("GET /v1/admin/sessions", s.sessions)
	m.HandleFunc("POST /v1/admin/sessions/revoke", s.revokeSessions)
	m.HandleFunc("GET /v1/admin/audit", s.auditList)
	m.HandleFunc("GET /v1/admin/audit/verify", s.auditVerify)

	if s.console != nil {
		m.Handle("GET /console/", http.StripPrefix("/console/", http.FileServerFS(s.console)))
		m.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/console/", http.StatusFound) })
	}
	return secure(m)
}

func secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Cache-Control", "no-store")
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		h.Set("Strict-Transport-Security", "max-age=31536000")
		r.Body = http.MaxBytesReader(w, r.Body, MaxBody)
		next.ServeHTTP(w, r)
	})
}

// --- helpers ---------------------------------------------------------------

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

type errorBody struct {
	Error   c.Error    `json:"error"`
	Reasons []c.Reason `json:"reasons,omitempty"`
}

func writeErr(w http.ResponseWriter, err error) {
	var e *core.Error
	if errors.As(err, &e) {
		writeJSON(w, e.Status, errorBody{Error: c.Error{Code: e.Code, Message: e.Message}, Reasons: e.Reasons})
		return
	}
	writeJSON(w, http.StatusInternalServerError, errorBody{Error: c.Error{Code: "internal_error", Message: "the request could not be completed"}})
}

func decode(r *http.Request, v any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return &core.Error{Status: http.StatusBadRequest, Code: "invalid_body", Message: "the request body is not valid JSON for this endpoint: " + err.Error()}
	}
	if dec.More() {
		return &core.Error{Status: http.StatusBadRequest, Code: "invalid_body", Message: "unexpected data after the JSON body"}
	}
	return nil
}

func (s *Server) clientIP(r *http.Request) string {
	if s.trustProxy {
		if xf := r.Header.Get("X-Forwarded-For"); xf != "" {
			return strings.TrimSpace(strings.Split(xf, ",")[0])
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// caller authenticates the request. A missing token yields an anonymous caller.
func (s *Server) caller(w http.ResponseWriter, r *http.Request) (*core.Caller, bool) {
	tok := ""
	if a := r.Header.Get("Authorization"); a != "" {
		if !strings.HasPrefix(a, "Bearer ") {
			writeJSON(w, http.StatusUnauthorized, errorBody{Error: c.Error{Code: "token_invalid", Message: "use Authorization: Bearer <HCG Connect access token>"}})
			return nil, false
		}
		tok = strings.TrimSpace(strings.TrimPrefix(a, "Bearer "))
	}
	id, err := s.svc.Authenticate(r.Context(), tok)
	if err != nil {
		writeErr(w, err)
		return nil, false
	}
	return &core.Caller{Identity: id, Organization: strings.ToLower(r.Header.Get("HCG-UEM-Organization")), IP: s.clientIP(r)}, true
}

func (s *Server) human(w http.ResponseWriter, r *http.Request) (*core.Caller, bool) {
	cl, ok := s.caller(w, r)
	if !ok {
		return nil, false
	}
	if cl.Identity == nil {
		writeJSON(w, http.StatusUnauthorized, errorBody{Error: c.Error{Code: "token_missing", Message: "an HCG Connect access token is required"}})
		return nil, false
	}
	return cl, true
}

func ctxHeader(r *http.Request) string { return r.Header.Get("HCG-UEM-Context") }

// --- public ----------------------------------------------------------------

func (s *Server) health(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"service": "hcg-uem", "version": c.Version, "environment": s.svc.Config().Environment,
		"proofContext": c.ProofContext, "postureSchema": c.PostureSchema})
}

func (s *Server) platforms(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"platforms": capabilities.Registry()})
}

func (s *Server) enrollChallenge(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.caller(w, r)
	if !ok {
		return
	}
	var req c.EnrollmentChallengeRequest
	if err := decode(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	ch, err := s.svc.EnrollmentChallenge(r.Context(), cl, req)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, ch)
}

func (s *Server) enroll(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.caller(w, r)
	if !ok {
		return
	}
	var req c.EnrollmentRequest
	if err := decode(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	res, err := s.svc.Enroll(r.Context(), cl, req)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, res)
}

func (s *Server) challenge(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.caller(w, r)
	if !ok {
		return
	}
	var req c.ChallengeRequest
	if err := decode(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	ch, err := s.svc.IssueChallenge(r.Context(), cl, req)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, ch)
}

func (s *Server) getChallenge(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.human(w, r)
	if !ok {
		return
	}
	ch, err := s.svc.GetChallenge(r.Context(), cl, r.PathValue("id"))
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, ch)
}

func (s *Server) verify(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.caller(w, r)
	if !ok {
		return
	}
	var req c.ProofSubmission
	if err := decode(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	d := s.svc.VerifyProof(r.Context(), cl, req)
	status := http.StatusOK
	if !d.Allowed {
		status = http.StatusForbidden
	}
	writeJSON(w, status, d)
}

func (s *Server) introspect(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.human(w, r)
	if !ok {
		return
	}
	var req c.IntrospectRequest
	if err := decode(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, s.svc.Introspect(r.Context(), cl, req))
}

func (s *Server) ownStatus(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.caller(w, r)
	if !ok {
		return
	}
	var req c.ProofSubmission
	if err := decode(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	st, err := s.svc.OwnDeviceStatus(r.Context(), cl, req)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

type postureBody struct {
	Proof  c.ProofSubmission `json:"proof"`
	Report json.RawMessage   `json:"report"`
}

func (s *Server) posture(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.caller(w, r)
	if !ok {
		return
	}
	var req postureBody
	if err := decode(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	var rep c.PostureReport
	dec := json.NewDecoder(strings.NewReader(string(req.Report)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rep); err != nil {
		writeErr(w, &core.Error{Status: http.StatusBadRequest, Code: "invalid_posture", Message: err.Error()})
		return
	}
	sum := sha256.Sum256(req.Report)
	st, err := s.svc.SubmitPosture(r.Context(), cl, req.Proof, rep, hex.EncodeToString(sum[:]))
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"compliance": st})
}

func (s *Server) rotate(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.caller(w, r)
	if !ok {
		return
	}
	var req core.RotateRequest
	if err := decode(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	cr, err := s.svc.RotateCredential(r.Context(), cl, req)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, cr)
}

func (s *Server) myDevices(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.human(w, r)
	if !ok {
		return
	}
	d, err := s.svc.MyDevices(r.Context(), cl)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"devices": d})
}

func (s *Server) ownerDeviceStatus(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.human(w, r)
	if !ok {
		return
	}
	doc, err := s.svc.OwnerDeviceStatus(r.Context(), cl, r.PathValue("id"))
	respond(w, doc, err)
}

func (s *Server) selfDeviceStatus(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.human(w, r)
	if !ok {
		return
	}
	var req c.ProofSubmission
	if err := decode(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	doc, err := s.svc.SelfDeviceStatus(r.Context(), cl, req)
	respond(w, doc, err)
}

// --- admin -----------------------------------------------------------------

func respond[T any](w http.ResponseWriter, v T, err error) {
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) overview(w http.ResponseWriter, r *http.Request) {
	if cl, ok := s.human(w, r); ok {
		v, err := s.svc.CommandCenter(r.Context(), cl)
		respond(w, v, err)
	}
}

func (s *Server) listDevices(w http.ResponseWriter, r *http.Request) {
	if cl, ok := s.human(w, r); ok {
		v, err := s.svc.ListDevices(r.Context(), cl)
		respond(w, map[string]any{"devices": v}, err)
	}
}

func (s *Server) getDevice(w http.ResponseWriter, r *http.Request) {
	if cl, ok := s.human(w, r); ok {
		v, err := s.svc.GetDevice(r.Context(), cl, r.PathValue("id"))
		respond(w, v, err)
	}
}

func (s *Server) transition(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.human(w, r)
	if !ok {
		return
	}
	var req core.TransitionRequest
	if err := decode(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	v, err := s.svc.TransitionDevice(r.Context(), cl, r.PathValue("id"), req, ctxHeader(r))
	respond(w, v, err)
}

func (s *Server) assign(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.human(w, r)
	if !ok {
		return
	}
	var req core.AssignRequest
	if err := decode(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	v, err := s.svc.AssignDevice(r.Context(), cl, r.PathValue("id"), req, ctxHeader(r))
	respond(w, v, err)
}

func (s *Server) classify(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.human(w, r)
	if !ok {
		return
	}
	var req struct {
		Classification string `json:"classification"`
		Reason         string `json:"reason"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	v, err := s.svc.ProposeClassification(r.Context(), cl, r.PathValue("id"), req.Classification, req.Reason, ctxHeader(r))
	respond(w, v, err)
}

func (s *Server) permission(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.human(w, r)
	if !ok {
		return
	}
	var req core.PermissionRequest
	if err := decode(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	v, err := s.svc.SetDevicePermission(r.Context(), cl, r.PathValue("id"), req, ctxHeader(r))
	respond(w, v, err)
}

func (s *Server) credential(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.human(w, r)
	if !ok {
		return
	}
	var req core.CredentialAction
	if err := decode(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	v, err := s.svc.ManageCredential(r.Context(), cl, r.PathValue("id"), r.PathValue("cred"), req, ctxHeader(r))
	respond(w, v, err)
}

func (s *Server) confirmPosture(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.human(w, r)
	if !ok {
		return
	}
	var req core.PostureConfirmation
	if err := decode(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	v, err := s.svc.ConfirmPosture(r.Context(), cl, r.PathValue("id"), req, ctxHeader(r))
	respond(w, map[string]any{"compliance": v}, err)
}

func (s *Server) recovery(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.human(w, r)
	if !ok {
		return
	}
	var req struct {
		Reason string `json:"reason"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	v, err := s.svc.StartRecovery(r.Context(), cl, r.PathValue("id"), req.Reason, ctxHeader(r))
	respond(w, v, err)
}

func (s *Server) listCodes(w http.ResponseWriter, r *http.Request) {
	if cl, ok := s.human(w, r); ok {
		v, err := s.svc.ListEnrollmentCodes(r.Context(), cl)
		respond(w, map[string]any{"codes": v}, err)
	}
}

func (s *Server) createCode(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.human(w, r)
	if !ok {
		return
	}
	var req c.EnrollmentCodeRequest
	if err := decode(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	v, err := s.svc.CreateEnrollmentCode(r.Context(), cl, req, ctxHeader(r))
	respond(w, v, err)
}

func (s *Server) revokeCode(w http.ResponseWriter, r *http.Request) {
	if cl, ok := s.human(w, r); ok {
		err := s.svc.RevokeEnrollmentCode(r.Context(), cl, r.PathValue("id"), ctxHeader(r))
		respond(w, map[string]any{"revoked": err == nil}, err)
	}
}

func (s *Server) listApprovals(w http.ResponseWriter, r *http.Request) {
	if cl, ok := s.human(w, r); ok {
		v, err := s.svc.ListApprovals(r.Context(), cl, c.ApprovalStatus(r.URL.Query().Get("status")))
		respond(w, map[string]any{"approvals": v}, err)
	}
}

func (s *Server) decide(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.human(w, r)
	if !ok {
		return
	}
	var req struct {
		Decision string `json:"decision"`
		Note     string `json:"note"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	v, err := s.svc.DecideApproval(r.Context(), cl, r.PathValue("id"), req.Decision, req.Note, ctxHeader(r))
	respond(w, v, err)
}

func (s *Server) governance(w http.ResponseWriter, r *http.Request) {
	if cl, ok := s.human(w, r); ok {
		v, err := s.svc.Governance(r.Context(), cl)
		respond(w, v, err)
	}
}

func (s *Server) propose(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.human(w, r)
	if !ok {
		return
	}
	var req struct {
		Kind     c.ApprovalKind  `json:"kind"`
		Document json.RawMessage `json:"document"`
		Reason   string          `json:"reason"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	v, err := s.svc.ProposeGovernanceChange(r.Context(), cl, req.Kind, req.Document, req.Reason, ctxHeader(r))
	respond(w, v, err)
}

func (s *Server) listRestrictions(w http.ResponseWriter, r *http.Request) {
	if cl, ok := s.human(w, r); ok {
		v, err := s.svc.ListRestrictions(r.Context(), cl)
		respond(w, map[string]any{"restrictions": v}, err)
	}
}

func (s *Server) activateRestriction(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.human(w, r)
	if !ok {
		return
	}
	var req core.RestrictionRequest
	if err := decode(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	v, err := s.svc.ActivateRestriction(r.Context(), cl, req)
	respond(w, v, err)
}

func (s *Server) liftRestriction(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.human(w, r)
	if !ok {
		return
	}
	var req struct {
		Reason string `json:"reason"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	v, err := s.svc.LiftRestriction(r.Context(), cl, r.PathValue("id"), req.Reason, ctxHeader(r))
	respond(w, v, err)
}

func (s *Server) sessions(w http.ResponseWriter, r *http.Request) {
	if cl, ok := s.human(w, r); ok {
		v, err := s.svc.ListContexts(r.Context(), cl)
		respond(w, map[string]any{"contexts": v}, err)
	}
}

func (s *Server) revokeSessions(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.human(w, r)
	if !ok {
		return
	}
	var req struct {
		Subject  string `json:"subject"`
		DeviceID string `json:"deviceId"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	n, err := s.svc.RevokeContexts(r.Context(), cl, req.Subject, req.DeviceID)
	respond(w, map[string]any{"revoked": n}, err)
}

func (s *Server) auditList(w http.ResponseWriter, r *http.Request) {
	if cl, ok := s.human(w, r); ok {
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		v, err := s.svc.AuditRecords(r.Context(), cl, r.URL.Query().Get("target"), limit)
		respond(w, map[string]any{"records": v}, err)
	}
}

func (s *Server) auditVerify(w http.ResponseWriter, r *http.Request) {
	if cl, ok := s.human(w, r); ok {
		v, err := s.svc.VerifyAudit(r.Context(), cl)
		respond(w, v, err)
	}
}
