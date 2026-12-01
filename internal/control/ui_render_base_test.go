package control

import (
	"os/exec"
	"strings"
	"testing"
)

// TestUIRenderHTMLResponsePolicy runs the real renderHTMLResponse with the real
// withRenderPolicy: the frame stays sandboxed and its srcdoc document opens with
// the policy that blocks every load, whatever base URL the caller passes.
func TestUIRenderHTMLResponsePolicy(t *testing.T) {
	core := readUIAsset(t, "js/core.js")
	base := strings.TrimPrefix(readUIAsset(t, "js/render-base.js"), "\ufeff")
	base = strings.ReplaceAll(base, "export function", "function")
	base = strings.ReplaceAll(base, "export const", "const")
	script := base + repeaterRenderJS(t, core, "export function renderHTMLResponse(raw,baseURL)") + `
const escAttr=s=>String(s).replaceAll('&','&amp;').replaceAll('"','&quot;').replaceAll('<','&lt;').replaceAll('>','&gt;');
const raw='HTTP/1.1 200 OK\r\n\r\n<html><head></head><body><img src="/logo.png"></body></html>';
const out=renderHTMLResponse(raw,'https://example.com/app/');
if(!out.includes('sandbox=""')||out.includes('allow-')||!out.includes('referrerpolicy="no-referrer"'))throw Error('sandbox weakened: '+out);
if(!out.includes('srcdoc="&lt;meta http-equiv=&quot;Content-Security-Policy&quot;'))throw Error('policy is not the first thing in srcdoc: '+out);
if(!out.includes('title="Rendered HTML (remote assets are not loaded)"'))throw Error('title does not say remote assets are not loaded: '+out);
for(const bad of [undefined,'','https://example.com/app/','http://example.com/x','javascript:alert(1)','/x']){
  const got=renderHTMLResponse(raw,bad);
  if(got.includes('base href'))throw Error('base injected for '+bad+': '+got);
}
`
	if out, err := exec.Command("node", "--input-type=module", "-e", script).CombinedOutput(); err != nil {
		t.Fatalf("renderHTMLResponse policy: %v\n%s", err, out)
	}
}

// TestUIRenderCallersPassFlowURL pins every Render caller to a base URL.
func TestUIRenderCallersPassFlowURL(t *testing.T) {
	for file, want := range map[string]string{
		"js/proxy.js": "renderHTMLResponse(raw,flowUrl(detail))",
		"js/tools.js": "renderHTMLResponse(raw,String(t.url||'').trim())",
	} {
		if !strings.Contains(readUIAsset(t, file), want) {
			t.Errorf("%s must call %s", file, want)
		}
	}
	drawer := readUIAsset(t, "js/flowdrawer.js")
	for _, want := range []string{"renderHTML: (raw, url) => renderHTMLResponse(raw, url)", "data-fd-res-view"} {
		if !strings.Contains(drawer, want) {
			t.Errorf("flowdrawer.js missing %s", want)
		}
	}
}
