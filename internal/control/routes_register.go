package control

import (
	"net/http"
	"strings"
)

func (h *Hub) routes() {
	f := &flowAPI{h}
	ic := &interceptAPI{h}
	set := &settingsAPI{h}
	sc := &scopeAPI{h}
	fd := &findingsAPI{h}
	tools := &toolsAPI{h}
	chk := &codecsAPI{h}
	proj := &projectAPI{h}
	and := &androidAPI{h}
	iosH := &iosAPI{h}
	oob := &oobAPI{h}
	az := &authzAPI{h}
	sess := &sessionAPI{h}
	meta := &metaAPI{h}
	ev := newEvidenceAPI(h)

	h.registerFlowRoutes(f)
	h.registerInterceptRoutes(ic)
	h.registerSettingsRoutes(set, and, iosH, sess)
	h.registerScopeRoutes(sc)
	h.registerFindingsRoutes(fd)
	h.registerToolsRoutes(tools)
	h.registerCodecRoutes(chk)
	h.registerProjectRoutes(proj)
	h.registerOobRoutes(oob)
	h.registerAuthzRoutes(az, ev)
	h.registerEvidenceRoutes(ev)
	h.registerMetaRoutes(meta)
	h.registerCollectionRoutes()
	h.registerAbilityRoutes()

	h.mux.HandleFunc("/", h.serveFallback)
}

// serveFallback is the catch-all behind every registered route. It has no method
// pattern, so it also receives requests no API route matched: those used to fall
// into the static-asset handler, which answered an unknown /api/ path with a
// text/plain 404 (API clients expect the JSON error envelope) and served a POST
// or DELETE to an asset path as if it were a GET.
func (h *Hub) serveFallback(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/api" || strings.HasPrefix(r.URL.Path, "/api/") {
		// 404 also for a known path under another method: an existing contract
		// (TestControlRoutesRejectMalformedBodiesWithout5xx) forbids 405 here.
		httpErr(w, http.StatusNotFound, "no such API route: "+r.Method+" "+r.URL.Path)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		httpErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	h.serveUI(w, r)
}

func (h *Hub) registerFlowRoutes(f *flowAPI) {
	h.mux.HandleFunc("GET /api/flows", f.listFlows)
	h.mux.HandleFunc("GET /api/flows/session-inspect", f.inspectSession)
	h.mux.HandleFunc("GET /api/flows/{id}/auth-timeline", f.authTimelineHandler)
	h.mux.HandleFunc("GET /api/flow-searches", f.listFlowSearches)
	h.mux.HandleFunc("POST /api/flow-searches", f.createFlowSearch)
	h.mux.HandleFunc("POST /api/flow-searches/test", f.testFlowSearch)
	h.mux.HandleFunc("GET /api/flow-searches/{name}/source", f.getFlowSearchSource)
	h.mux.HandleFunc("PUT /api/flow-searches/{name}", f.updateFlowSearch)
	h.mux.HandleFunc("DELETE /api/flow-searches/{name}", f.deleteFlowSearch)
	h.mux.HandleFunc("GET /api/flows/inscope", f.trafficInScope)
	h.mux.HandleFunc("GET /api/params", f.listParams)
	h.mux.HandleFunc("GET /api/flows/{id}", f.getFlow)
	h.mux.HandleFunc("GET /api/flows/{id}/raw", f.getFlowRaw)
	h.mux.HandleFunc("GET /api/flows/{id}/slice", f.getFlowSlice)
	h.mux.HandleFunc("GET /api/flows/{id}/decoded", f.getFlowDecoded)
	h.mux.HandleFunc("GET /api/flows/{id}/preview.png", f.getFlowPreviewPNG)
	h.mux.HandleFunc("GET /api/flows/{id}/browser-render", f.getFlowBrowserRender)
	h.mux.HandleFunc("GET /api/flows/{id}/body", f.getFlowBody)
	h.mux.HandleFunc("GET /api/flows/{id}/ws", f.flowWS)
	h.mux.HandleFunc("PUT /api/flows/{id}/ws/{frameId}/note", f.putWSFrameNote)
	h.mux.HandleFunc("GET /api/flows/{id}/analyze", f.analyzeFlow)
	h.mux.HandleFunc("GET /api/flows/{id}/curl", f.flowCurl)
	h.mux.HandleFunc("GET /api/flows/diff", f.diffFlows)
	h.mux.HandleFunc("PUT /api/flows/{id}/note", f.setFlowNote)
	h.mux.HandleFunc("PUT /api/flows/{id}/color", f.setFlowColor)
	h.mux.HandleFunc("POST /api/flows/color", f.setFlowColorBulk)
	h.mux.HandleFunc("PUT /api/flows/{id}/interception", f.putFlowInterception)
	h.mux.HandleFunc("PUT /api/flows/{id}/tags", f.setFlowTags)
	h.mux.HandleFunc("POST /api/flows/tags", f.addFlowTagsBulk)
	h.mux.HandleFunc("GET /api/tags", f.listTags)
	h.mux.HandleFunc("PUT /api/tags/{tag}/color", f.setTagColor)
	h.mux.HandleFunc("POST /api/flows/delete", f.deleteFlows)
	h.mux.HandleFunc("POST /api/flows/purge", f.purgeFlows)
	h.mux.HandleFunc("GET /api/flows/suppressed", f.getSuppressedFlows)
	pb := &playbooksAPI{h}
	h.mux.HandleFunc("GET /api/playbooks", pb.listPlaybooks)
	h.mux.HandleFunc("GET /api/playbooks/match", pb.matchPlaybooks)
	h.mux.HandleFunc("GET /api/playbooks/coverage", pb.listPlaybookCoverage)
	h.mux.HandleFunc("POST /api/playbooks/coverage", pb.recordPlaybookCoverage)
	h.mux.HandleFunc("GET /api/playbooks/{id}", pb.getPlaybook)
	h.mux.HandleFunc("GET /api/flows/prune/pending", f.listPendingPrunes)
	h.mux.HandleFunc("POST /api/flows/prune/undo", f.undoPrune)
	h.mux.HandleFunc("POST /api/flows/gc", f.gcBodies)
	h.mux.HandleFunc("GET /api/flows/retention", f.getRetention)
	h.mux.HandleFunc("PUT /api/flows/retention", f.putRetention)
	h.mux.HandleFunc("POST /api/flows/retention/run", f.runRetention)
	h.mux.HandleFunc("GET /api/hosts/stats", f.hostStats)
	h.mux.HandleFunc("GET /api/endpoints", f.listEndpoints)
	h.mux.HandleFunc("GET /api/rules", f.listRules)
	h.mux.HandleFunc("POST /api/rules", f.createRule)
	h.mux.HandleFunc("PUT /api/rules/{id}", f.updateRule)
	h.mux.HandleFunc("DELETE /api/rules/{id}", f.deleteRule)
}

func (h *Hub) registerInterceptRoutes(ic *interceptAPI) {
	h.mux.HandleFunc("GET /api/intercept", ic.getIntercept)
	h.mux.HandleFunc("GET /api/intercept/held/{id}/raw", ic.getInterceptHeldRaw)
	h.mux.HandleFunc("GET /api/intercept/held/{id}/body", ic.getInterceptHeldBody)
	h.mux.HandleFunc("POST /api/intercept/toggle", ic.toggleIntercept)
	h.mux.HandleFunc("POST /api/intercept/filter", ic.setInterceptFilter)
	h.mux.HandleFunc("POST /api/intercept/{id}/forward", ic.forwardIntercept)
	h.mux.HandleFunc("POST /api/intercept/{id}/drop", ic.dropIntercept)
	h.mux.HandleFunc("POST /api/intercept/{id}/drop-pending", ic.setDropPending)
	h.mux.HandleFunc("POST /api/intercept/response/toggle", ic.toggleResponseIntercept)
	h.mux.HandleFunc("POST /api/intercept/response/{id}/forward", ic.forwardResponse)
	h.mux.HandleFunc("POST /api/intercept/response/{id}/drop", ic.dropResponse)
	h.mux.HandleFunc("POST /api/intercept/response/{id}/drop-pending", ic.setResponseDropPending)
}

func (h *Hub) registerSettingsRoutes(set *settingsAPI, and *androidAPI, ios *iosAPI, sess *sessionAPI) {
	h.mux.HandleFunc("GET /api/settings", set.getSettings)
	h.mux.HandleFunc("PUT /api/settings", set.putSettings)
	h.mux.HandleFunc("GET /api/ui/{panel}", h.getUIState)
	h.mux.HandleFunc("PUT /api/ui/{panel}", h.putUIState)
	h.mux.HandleFunc("GET /api/network/hosts", set.getNetworkHosts)
	h.mux.HandleFunc("GET /api/proxy/device-endpoint", set.getDeviceProxyEndpoint)
	h.mux.HandleFunc("POST /api/proxy/device-endpoint", set.setDeviceProxyEndpoint)
	h.mux.HandleFunc("GET /api/sysproxy", set.getSysProxy)
	h.mux.HandleFunc("POST /api/sysproxy", set.setSysProxy)
	h.mux.HandleFunc("GET /api/test-browser", set.getTestBrowser)
	h.mux.HandleFunc("POST /api/test-browser/launch", set.postTestBrowserLaunch)
	h.mux.HandleFunc("GET /api/chrome", set.getChromeStatus)
	h.mux.HandleFunc("POST /api/chrome/install", set.postChromeInstall)
	h.mux.HandleFunc("GET /api/ca.crt", set.getCA)
	h.mux.HandleFunc("GET /openapi.json", (&metaAPI{h}).openapi)
	h.mux.HandleFunc("GET /api/android/status", and.getAndroidStatus)
	h.mux.HandleFunc("POST /api/android/proxy", and.postAndroidProxy)
	h.mux.HandleFunc("POST /api/android/unproxy", and.postAndroidUnproxy)
	h.mux.HandleFunc("POST /api/android/install-ca", and.postAndroidInstallCA)
	h.mux.HandleFunc("POST /api/android/setup", and.postAndroidSetup)
	h.mux.HandleFunc("GET /api/android/magisk-module.zip", and.getAndroidMagiskModule)
	h.mux.HandleFunc("GET /api/ios/status", ios.getIOSStatus)
	h.mux.HandleFunc("GET /api/ios/profile.mobileconfig", ios.getIOSProfile)
	h.mux.HandleFunc("POST /api/ios/setup", ios.postIOSSetup)
	h.mux.HandleFunc("POST /api/ios/install-ca", ios.postIOSInstallCA)
	h.mux.HandleFunc("POST /api/ios/open-profile", ios.postIOSOpenProfile)
	h.mux.HandleFunc("GET /api/ios/ssh/status", ios.getIOSSSHStatus)
	h.mux.HandleFunc("POST /api/ios/ssh/status", ios.postIOSSSHStatus)
	h.mux.HandleFunc("POST /api/ios/ssh/setup", ios.postIOSSSHSetup)
	h.mux.HandleFunc("POST /api/ios/ssh/install-ca", ios.postIOSSSHInstallCA)
	h.mux.HandleFunc("GET /api/session", sess.getSession)
	h.mux.HandleFunc("POST /api/session", sess.setSession)
	h.mux.HandleFunc("POST /api/session/login/run", sess.runLoginMacro)
	h.mux.HandleFunc("POST /api/session/login/test", sess.testLoginMacro)
	h.mux.HandleFunc("POST /api/session/login/from-flow/{id}", sess.loginMacroFromFlow)
}

func (h *Hub) registerScopeRoutes(sc *scopeAPI) {
	h.mux.HandleFunc("GET /api/scope", sc.listScope)
	h.mux.HandleFunc("POST /api/scope", sc.createScope)
	h.mux.HandleFunc("PUT /api/scope/{id}", sc.updateScope)
	h.mux.HandleFunc("DELETE /api/scope/{id}", sc.deleteScope)
}

func (h *Hub) registerFindingsRoutes(fd *findingsAPI) {
	h.mux.HandleFunc("GET /api/findings", fd.listFindings)
	h.mux.HandleFunc("GET /api/findings/deleted", fd.deletedFindings)
	h.mux.HandleFunc("GET /api/finding-revisions/{id}", fd.findingRevisions)
	h.mux.HandleFunc("GET /api/finding-revisions/{id}/{revisionId}", fd.findingRevision)
	h.mux.HandleFunc("POST /api/finding-revisions/{id}/{revisionId}/restore", fd.restoreFinding)
	h.mux.HandleFunc("GET /api/findings/tags", fd.listFindingTags)
	h.mux.HandleFunc("GET /api/findings/report", fd.findingsReport)
	h.mux.HandleFunc("GET /api/findings/readiness", fd.reportReadiness)
	h.mux.HandleFunc("GET /api/findings/images/{hash}", fd.getFindingImage)
	h.mux.HandleFunc("POST /api/findings", fd.createFinding)
	h.mux.HandleFunc("POST /api/finding-targets/preview", fd.previewFindingTargets)
	h.mux.HandleFunc("POST /api/findings/{id}/normalize-targets", fd.normalizeFindingTargets)
	h.mux.HandleFunc("GET /api/finding-quality/{id}", fd.findingQuality)
	h.mux.HandleFunc("GET /api/finding-export/{id}", fd.exportFinding)
	h.mux.HandleFunc("GET /api/findings/{id}", fd.getFinding)
	h.mux.HandleFunc("PATCH /api/findings/{id}", fd.updateFinding)
	h.mux.HandleFunc("DELETE /api/findings/{id}", fd.deleteFinding)
	h.mux.HandleFunc("POST /api/findings/{id}/flows", fd.attachFindingFlow)
	h.mux.HandleFunc("DELETE /api/findings/{id}/flows/{flowId}", fd.detachFindingFlow)
	h.mux.HandleFunc("POST /api/findings/{id}/images", fd.attachFindingImage)
	h.mux.HandleFunc("POST /api/findings/{id}/images/{hash}/classify", fd.classifyFindingImage)
	h.mux.HandleFunc("POST /api/findings/{id}/flow-preview", fd.attachFindingFlowPreview)
	h.mux.HandleFunc("POST /api/findings/{id}/browser-render", fd.attachFindingBrowserRender)
	h.mux.HandleFunc("POST /api/findings/{id}/retest", fd.retestFinding)
}

func (h *Hub) registerToolsRoutes(tools *toolsAPI) {
	h.mux.HandleFunc("POST /api/repeater/send", tools.repeaterSend)
	h.mux.HandleFunc("GET /api/repeater/history", tools.repeaterHistory)
	h.mux.HandleFunc("POST /api/repeater/params/parse", tools.repeaterParamsParse)
	h.mux.HandleFunc("POST /api/repeater/params/build", tools.repeaterParamsBuild)
	h.mux.HandleFunc("POST /api/intruder/start", tools.intruderStart)
	h.mux.HandleFunc("POST /api/intruder/stop", tools.intruderStop)
	h.mux.HandleFunc("GET /api/intruder/state", tools.intruderState)
	h.mux.HandleFunc("GET /api/intruder/results", tools.intruderResults)
	h.mux.HandleFunc("POST /api/ws/send", tools.wsSend)
	h.mux.HandleFunc("POST /api/decode", tools.decode)
	h.mux.HandleFunc("POST /api/selection-decode", tools.selectionDecode)
	h.mux.HandleFunc("POST /api/flows/{id}/replay", tools.replayFlow)
	h.mux.HandleFunc("GET /replay/{id}", tools.replayPage)
}

func (h *Hub) registerCodecRoutes(chk *codecsAPI) {
	h.mux.HandleFunc("GET /api/codecs", chk.listCodecs)
	h.mux.HandleFunc("GET /api/codecs/reference", chk.codecsReference)
	h.mux.HandleFunc("POST /api/codecs/test", chk.testCodec)
	h.mux.HandleFunc("POST /api/codecs/encode", chk.encodeCodec)
	h.mux.HandleFunc("GET /api/codecs/{id}", chk.getCodec)
	h.mux.HandleFunc("PUT /api/codecs/{id}", chk.saveCodec)
	h.mux.HandleFunc("DELETE /api/codecs/{id}", chk.deleteCodec)
}

func (h *Hub) registerProjectRoutes(proj *projectAPI) {
	h.mux.HandleFunc("GET /api/interception-setup", proj.getInterceptionSetup)
	h.mux.HandleFunc("PUT /api/interception-setup", proj.putInterceptionSetup)
	h.mux.HandleFunc("GET /api/engagement-brief", proj.getEngagementBrief)
	h.mux.HandleFunc("PUT /api/engagement-brief", proj.putEngagementBrief)
	h.mux.HandleFunc("GET /api/report-branding", proj.getReportBranding)
	h.mux.HandleFunc("PUT /api/report-branding", proj.putReportBranding)
	h.mux.HandleFunc("GET /api/project/readiness", proj.getProjectReadiness)
	h.mux.HandleFunc("GET /api/notes", proj.getNotes)
	h.mux.HandleFunc("PUT /api/notes", proj.putNotes)
	h.mux.HandleFunc("PATCH /api/notes", proj.patchNotes)
	h.mux.HandleFunc("POST /api/notes/images", proj.postNotesImage)
	h.mux.HandleFunc("GET /api/notes/images/{id}", proj.getNotesImage)
	h.mux.HandleFunc("GET /api/export/har", proj.exportHAR)
	h.mux.HandleFunc("POST /api/import/har", proj.importHAR)
	h.mux.HandleFunc("POST /api/import/postman", proj.importPostman)
	h.mux.HandleFunc("POST /api/import/burp", proj.importBurp)
	h.mux.HandleFunc("GET /api/export/project", proj.exportProject)
	h.mux.HandleFunc("POST /api/import/project", proj.importProject)
	h.mux.HandleFunc("GET /api/export/full", proj.exportFull)
	h.mux.HandleFunc("POST /api/import/full", proj.importFull)
	h.mux.HandleFunc("POST /api/export/full/file", proj.exportFullFile)
	h.mux.HandleFunc("POST /api/import/full/file", proj.importFullFile)
	h.mux.HandleFunc("GET /api/views", proj.listViews)
	h.mux.HandleFunc("POST /api/views", proj.createView)
	h.mux.HandleFunc("DELETE /api/views/{id}", proj.deleteView)
	h.mux.HandleFunc("GET /api/project", proj.apiProject)
	h.mux.HandleFunc("POST /api/project/folder", proj.setProjectFolder)
	h.mux.HandleFunc("POST /api/project/switch", proj.switchProject)
}

func (h *Hub) registerOobRoutes(oob *oobAPI) {
	h.mux.HandleFunc("/oob/", oob.oobCatch)
	h.mux.HandleFunc("GET /api/oob/state", oob.oobState)
	h.mux.HandleFunc("POST /api/oob/new", oob.oobNew)
	h.mux.HandleFunc("POST /api/oob/base", oob.oobSetBase)
	h.mux.HandleFunc("DELETE /api/oob/interactions", oob.oobClear)
}

// registerAuthzRoutes also carries /api/readiness and /api/tls-diagnosis even
// though neither is about role-based authz replay: buildReadiness (readiness.go)
// calls h.authzIdentities() to populate its "auth_identities" check, and
// buildTLSDiagnosis (tlsdiag.go) is colocated on the same authzAPI receiver only
// because buildReadiness calls it directly. See the doc comments on
// buildReadiness/buildTLSDiagnosis for the full rationale — moving them to a
// neutral receiver (e.g. metaAPI) would require either duplicating
// authzIdentities() or introducing a cross-group call, which isn't worth it for a
// cosmetic regroup.
func (h *Hub) registerAuthzRoutes(az *authzAPI, ev *evidenceAPI) {
	h.mux.HandleFunc("GET /api/authz", az.getAuthz)
	h.mux.HandleFunc("POST /api/authz", az.setAuthz)
	h.mux.HandleFunc("POST /api/authz/identity", az.addAuthzIdentity)
	h.mux.HandleFunc("DELETE /api/authz/identity/{name}", az.removeAuthzIdentity)
	h.mux.HandleFunc("GET /api/authz/identities/{name}", az.getAuthzIdentity)
	h.mux.HandleFunc("PATCH /api/authz/identities/{name}", az.patchAuthzIdentity)
	h.mux.HandleFunc("POST /api/authz/identities/{name}/check", az.checkAuthzIdentity)
	h.mux.HandleFunc("POST /api/authz/identities/{name}/refresh-from-flow/{id}", az.refreshAuthzIdentityFromFlow)
	h.mux.HandleFunc("GET /api/authz/runs", az.listAuthzRuns)
	h.mux.HandleFunc("GET /api/authz/runs/{id}", az.getAuthzRun)
	h.mux.HandleFunc("DELETE /api/authz/runs/{id}", az.deleteAuthzRun)
	h.mux.HandleFunc("GET /api/readiness", az.getReadiness)
	h.mux.HandleFunc("GET /api/tls-diagnosis", az.getTLSDiagnosis)
	h.mux.HandleFunc("GET /api/authz/flow-auth/{id}", az.authzFlowAuth)
	h.mux.HandleFunc("POST /api/authz/from-flow/{id}", az.authzPromoteFromFlow)
	h.mux.HandleFunc("POST /api/authz/check-sessions", az.authzCheckSessions)
	h.mux.HandleFunc("POST /api/authz/run", ev.captureAuthzRun(az.authzRun))
	h.mux.HandleFunc("POST /api/authz/differential", az.authzDifferentialRun)
	h.mux.HandleFunc("POST /api/authz/cross-host-replay", az.authzCrossHostReplay)
}

func (h *Hub) registerMetaRoutes(meta *metaAPI) {
	h.mux.HandleFunc("GET /api/keys", meta.listKeys)
	h.mux.HandleFunc("POST /api/keys", meta.createKey)
	h.mux.HandleFunc("DELETE /api/keys/{id}", meta.deleteKey)
	h.mux.HandleFunc("GET /api/allowlist", meta.listAllowlist)
	h.mux.HandleFunc("POST /api/allowlist", meta.createAllowlist)
	h.mux.HandleFunc("DELETE /api/allowlist/{id}", meta.deleteAllowlist)
	h.mux.HandleFunc("GET /api/version", meta.apiVersion)
	h.mux.HandleFunc("GET /api/update", meta.apiUpdateStatus)
	h.mux.HandleFunc("POST /api/update", meta.apiUpdateStart)
	h.mux.HandleFunc("POST /api/update/restart", meta.apiUpdateRestart)
	h.mux.HandleFunc("GET /api/activity", meta.listActivity)
	h.mux.HandleFunc("POST /api/activity", h.rejectActivity)
	h.mux.HandleFunc("DELETE /api/activity", meta.clearActivity)
	h.mux.HandleFunc("GET /api/reference", meta.apiReference)
	h.mux.HandleFunc("GET /api/mcp", meta.apiMCP)
	h.mux.HandleFunc("GET /api/mcp/capabilities", meta.apiMCPCapabilities)
	h.mux.HandleFunc("GET /api/capabilities", meta.apiMCPCapabilities)
	h.mux.HandleFunc("POST /api/finding-cvss", meta.evaluateCVSS)
	h.mux.HandleFunc("POST /api/redact", meta.redactValue)
	h.mux.HandleFunc("POST /mcp", h.handleMCP)
	h.mux.HandleFunc("GET /mcp", h.handleMCP)
	h.mux.HandleFunc("OPTIONS /mcp", h.handleMCP)
	h.mux.HandleFunc("GET /api/events", meta.handleEvents)
	// Browser session auth (remote access): login page + cookie mint/clear.
	h.mux.HandleFunc("GET /login", h.serveLogin)
	h.mux.HandleFunc("POST /api/session/auth", h.sessionLogin)
	h.mux.HandleFunc("POST /api/session/logout", h.sessionLogout)
	h.mux.HandleFunc("GET /api/session/access-key", h.sessionAccessKey)
	// Share (remote access via Cloudflare quick tunnel).
	h.mux.HandleFunc("GET /api/share/status", h.shareStatus)
	h.mux.HandleFunc("POST /api/share/start", h.shareStart)
	h.mux.HandleFunc("POST /api/share/stop", h.shareStop)
	// Project merge (pull/push union with a peer).
	h.mux.HandleFunc("GET /api/merge/status", h.mergeStatus)
	h.mux.HandleFunc("POST /api/merge/file", h.mergeFile)
	h.mux.HandleFunc("POST /api/merge/pull", h.mergePull)
	h.mux.HandleFunc("POST /api/merge/push", h.mergePush)

	// Project vault client (always-on remote archive store, e.g. Tailscale Serve).
	h.mux.HandleFunc("GET /api/vault/config", h.getVaultConfig)
	h.mux.HandleFunc("PUT /api/vault/config", h.putVaultConfig)
	h.mux.HandleFunc("GET /api/vault/remote", h.vaultList)
	h.mux.HandleFunc("POST /api/vault/backup", h.vaultBackup)
	h.mux.HandleFunc("POST /api/vault/import", h.vaultImport)
	h.mux.HandleFunc("POST /api/vault/merge", h.vaultMerge)
}

// registerEvidenceRoutes wires the evidence render family: Intruder attack
// records and renders, authz/diff/waterfall/chain renders, and the attach path.
func (h *Hub) registerEvidenceRoutes(ev *evidenceAPI) {
	h.mux.HandleFunc("GET /api/intruder/attacks", ev.intruderAttacks)
	h.mux.HandleFunc("GET /api/intruder/attacks/{id}", ev.intruderAttack)
	h.mux.HandleFunc("GET /api/intruder/attacks/{id}/render.png", ev.intruderAttackRender)
	h.mux.HandleFunc("GET /api/intruder/attacks/{id}/render", ev.intruderAttackRender)
	h.mux.HandleFunc("GET /api/evidence-render", ev.getEvidenceRender)
	h.mux.HandleFunc("GET /api/render/authz/{runId}", ev.getAuthzRender)
	h.mux.HandleFunc("GET /api/render/flow-diff.png", ev.getFlowDiffRender)
	h.mux.HandleFunc("GET /api/render/flow-compare.png", ev.getFlowCompareRender)
	h.mux.HandleFunc("GET /api/render/flow-waterfall.png", ev.getFlowWaterfallRender)
	h.mux.HandleFunc("GET /api/render/finding-chain.png", ev.getFindingChainRender)
	h.mux.HandleFunc("POST /api/findings/{id}/evidence-render", ev.attachEvidenceRender)
}

func (h *Hub) registerAbilityRoutes() {
	ab := &abilitiesAPI{h}
	h.mux.HandleFunc("GET /api/abilities", ab.list)
	h.mux.HandleFunc("GET /api/abilities/{id}", ab.get)
	h.mux.HandleFunc("POST /api/abilities/install", ab.install)
	h.mux.HandleFunc("POST /api/abilities/scaffold", ab.scaffold)
	h.mux.HandleFunc("POST /api/abilities/reload", ab.reload)
	h.mux.HandleFunc("POST /api/abilities/{id}/trust", ab.trust)
	h.mux.HandleFunc("POST /api/abilities/{id}/revoke", ab.revoke)
	h.mux.HandleFunc("POST /api/abilities/{id}/toggle", ab.toggle)
	h.mux.HandleFunc("POST /api/abilities/{id}/actions/{action}", ab.runAction)
	h.mux.HandleFunc("GET /api/abilities/{id}/export", ab.export)
	h.mux.HandleFunc("DELETE /api/abilities/{id}", ab.remove)
	h.mux.HandleFunc("GET /abilities/{id}/{revision}/{asset...}", ab.serveAsset)
}
