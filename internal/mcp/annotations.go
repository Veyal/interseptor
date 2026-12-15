package mcp

// The MCP specification defines optional per-tool annotations — readOnlyHint,
// destructiveHint and openWorldHint — so a client can tell a read from a delete
// before calling it. Without them every tool looked equally safe: a client
// could not ask the human before a call that sends traffic to a target or wipes
// a project.
//
// toolClasses is the reviewed classification of every registered tool. It is
// written out rather than inferred from handlers: whether a tool touches the
// outside world is a decision, not something a POST happens to imply.

// toolClass is the risk class shared by tools with the same blast radius.
type toolClass string

const (
	// classReadOnlyLocal reads project data and nothing else.
	classReadOnlyLocal toolClass = "ro_local"
	// classReadOnlyOpen reads from a remote service.
	classReadOnlyOpen toolClass = "ro_open"
	// classSend sends traffic to a target or changes a device.
	classSend toolClass = "send"
	// classReach contacts a remote service, additive only.
	classReach toolClass = "reach"
	// classReplace deletes, replaces or overwrites local project data, or
	// holds live traffic.
	classReplace toolClass = "replace"
	// classAdd adds or edits local project data.
	classAdd toolClass = "add"
)

// toolHints are the annotation values a class implies. hasDestructive is false
// for the read-only classes because destructiveHint only describes a write;
// sending it on a read would be noise the spec's default already covers.
type toolHints struct {
	readOnly       bool
	destructive    bool
	hasDestructive bool
	openWorld      bool
}

// classHints maps each class to its hints. destructiveHint is present exactly
// when readOnlyHint is false, so a client can trust its presence.
var classHints = map[toolClass]toolHints{
	classReadOnlyLocal: {readOnly: true, openWorld: false},
	classReadOnlyOpen:  {readOnly: true, openWorld: true},
	classSend:          {destructive: true, hasDestructive: true, openWorld: true},
	classReach:         {destructive: false, hasDestructive: true, openWorld: true},
	classReplace:       {destructive: true, hasDestructive: true, openWorld: false},
	classAdd:           {destructive: false, hasDestructive: true, openWorld: false},
}

// toolClasses classifies every tool in registerTools. A tool added without an
// entry fails TestEveryRegisteredToolHasARiskClass instead of reaching a client
// unannotated.
var toolClasses = map[string]toolClass{
	"finding_readiness":              classReadOnlyLocal,
	"list_finding_revisions":         classReadOnlyLocal,
	"get_finding_revision":           classReadOnlyLocal,
	"restore_finding_revision":       classReplace,
	"preview_finding_targets":        classReadOnlyLocal,
	"normalize_finding_targets":      classAdd,
	"redact_value":                   classReadOnlyLocal,
	"evaluate_finding_cvss":          classReadOnlyLocal,
	"render_intruder_preview":        classAdd,
	"render_evidence":                classAdd,
	"list_endpoints":                 classReadOnlyLocal,
	"list_params":                    classReadOnlyLocal,
	"list_collections":               classReadOnlyLocal,
	"get_collection":                 classReadOnlyLocal,
	"run_request":                    classSend,
	"run_collection":                 classSend,
	"set_variable":                   classAdd,
	"script_approval_status":         classReadOnlyLocal,
	"collection_identity_matrix":     classSend,
	"collection_openapi_coverage":    classReadOnlyLocal,
	"collection_intruder_handoff":    classReadOnlyLocal,
	"collection_example_diff":        classReadOnlyLocal,
	"collection_run_timing":          classReadOnlyLocal,
	"collection_attach_run_evidence": classAdd,
	"list_flows":                     classReadOnlyLocal,
	"get_flow":                       classReadOnlyLocal,
	"analyze_flow":                   classReadOnlyLocal,
	"audit_endpoint":                 classReadOnlyLocal,
	"flow_as_curl":                   classReadOnlyLocal,
	"diff_flows":                     classReadOnlyLocal,
	"set_note":                       classAdd,
	"set_flow_color":                 classAdd,
	"tag_flow":                       classAdd,
	"untag_flow":                     classAdd,
	"list_tags":                      classReadOnlyLocal,
	"get_interception_setup":         classReadOnlyLocal,
	"set_interception_setup":         classReplace,
	"annotate_flow_interception":     classAdd,
	"get_engagement_brief":           classReadOnlyLocal,
	"set_engagement_brief":           classReplace,
	"get_notes":                      classReadOnlyLocal,
	"set_notes":                      classReplace,
	"append_notes":                   classAdd,
	"create_finding":                 classAdd,
	"list_findings":                  classReadOnlyLocal,
	"get_finding":                    classReadOnlyLocal,
	"list_finding_tags":              classReadOnlyLocal,
	"update_finding":                 classAdd,
	"add_finding_poc":                classAdd,
	"record_finding_from_flow":       classAdd,
	"add_finding_image":              classAdd,
	"classify_finding_image":         classAdd,
	"render_flow_preview":            classAdd,
	"render_flow_browser":            classAdd,
	"remove_finding_poc":             classReplace,
	"delete_finding":                 classReplace,
	"export_report":                  classReadOnlyLocal,
	"export_full_project":            classReplace,
	"import_full_project":            classReplace,
	"vault_list":                     classReadOnlyOpen,
	"vault_backup":                   classReach,
	"vault_import":                   classReach,
	"vault_merge":                    classReach,
	"send_request":                   classSend,
	"start_intruder":                 classSend,
	"intruder_state":                 classReadOnlyLocal,
	"list_codecs":                    classReadOnlyLocal,
	"test_codec":                     classReadOnlyLocal,
	"save_codec":                     classReplace,
	"delete_codec":                   classReplace,
	"get_flow_decoded":               classReadOnlyLocal,
	"encode_codec":                   classReadOnlyLocal,
	"get_intercept":                  classReadOnlyLocal,
	"set_intercept":                  classReplace,
	"set_response_intercept":         classReplace,
	"forward_request":                classSend,
	"drop_request":                   classSend,
	"forward_response":               classSend,
	"drop_response":                  classSend,
	"list_rules":                     classReadOnlyLocal,
	"add_rule":                       classAdd,
	"update_rule":                    classAdd,
	"delete_rule":                    classReplace,
	"list_ws_frames":                 classReadOnlyLocal,
	"set_ws_frame_note":              classAdd,
	"ws_send":                        classSend,
	"list_scope":                     classReadOnlyLocal,
	"add_scope_rule":                 classAdd,
	"get_settings":                   classReadOnlyLocal,
	"set_session":                    classReplace,
	"decode":                         classReadOnlyLocal,
	"ca_info":                        classReadOnlyLocal,
	"android_status":                 classReadOnlyLocal,
	"android_setup":                  classSend,
	"android_teardown":               classSend,
	"ios_status":                     classReadOnlyLocal,
	"ios_setup":                      classSend,
	"ios_install_ca":                 classSend,
	"ios_ssh_status":                 classReach,
	"ios_ssh_setup":                  classSend,
	"ios_ssh_install_ca":             classSend,
	"check_readiness":                classReadOnlyLocal,
	"detect_ssl_pinning":             classReadOnlyLocal,
	"scope_from_url":                 classAdd,
	"host_stats":                     classReadOnlyLocal,
	"prune_history":                  classReplace,
	"list_playbooks":                 classReadOnlyLocal,
	"get_playbook":                   classReadOnlyLocal,
	"match_playbooks":                classReadOnlyLocal,
	"record_playbook_coverage":       classAdd,
	"playbook_coverage":              classReadOnlyLocal,
	"list_suppressed":                classReadOnlyLocal,
	"prune_undo":                     classReplace,
	"prune_pending":                  classReadOnlyLocal,
	"run_login_macro":                classSend,
	"get_authz":                      classReadOnlyLocal,
	"list_authz":                     classReadOnlyLocal,
	"set_authz":                      classReplace,
	"add_authz_identity":             classAdd,
	"list_authz_runs":                classReadOnlyLocal,
	"get_authz_run":                  classReadOnlyLocal,
	"remove_authz_identity":          classReplace,
	"authz_differential":             classSend,
	"auth_timeline":                  classReadOnlyLocal,
	"authz_run":                      classSend,
	"authz_check_sessions":           classSend,
	"cross_host_token_replay":        classSend,
	"oob_state":                      classReadOnlyLocal,
	"oob_new":                        classAdd,
	"oob_set_base":                   classAdd,
	"oob_enable":                     classAdd,
	"get_flow_auth":                  classReadOnlyLocal,
	"promote_flow_to_authz":          classAdd,
	"set_login_macro_from_flow":      classReplace,
	"set_login_macro":                classReplace,
	"test_login_macro":               classSend,
	"list_abilities":                 classReadOnlyLocal,
	"run_ability_action":             classSend,
}

// annotationsFor renders the tools/list annotations object for name. It returns
// nil for an unclassified tool so the registry test catches the omission.
func annotationsFor(name string) map[string]any {
	h, ok := classHints[toolClasses[name]]
	if !ok {
		return nil
	}
	ann := map[string]any{"readOnlyHint": h.readOnly, "openWorldHint": h.openWorld}
	if h.hasDestructive {
		ann["destructiveHint"] = h.destructive
	}
	return ann
}
