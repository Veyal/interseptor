package control

import "testing"

// When findings editing is locked to agent-only mode, write entry points still
// offer an in-place enable control (toast action and empty-state button) while
// core.js also exposes toggleFindingsEditing() for the inline Findings header lock pill.
func TestUIFindingsEditingOffOffersEnableInPlace(t *testing.T) {
	core := executableJS(readUIAsset(t, "js/core.js"))
	requireUIRegex(t, core, `export function requireFindingsEditing\(\)\{[\s\S]*?b\.textContent='Enable editing'[\s\S]*?enableFindingsEditing\(\)`)
	requireUIRegex(t, core, `export function enableFindingsEditing\(\)\{[\s\S]*?\$\('#findingsUIEditingToggle'\)[\s\S]*?b\.click\(\)`)
	requireUIRegex(t, core, `export function toggleFindingsEditing\(\)\{[\s\S]*?\$\('#findingsUIEditingToggle'\)[\s\S]*?b\.click\(\)`)

	findings := executableJS(readUIAsset(t, "js/findings.js"))
	requireUIContains(t, findings,
		`id="findEmptyEnable">Enable findings editing</button>`,
		`box.querySelector('#findEmptyEnable')`,
		`enable.onclick = () => { enableFindingsEditing(); }`,
	)
}
