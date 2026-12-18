package inventory

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestReviewMarkupObservations(t *testing.T) {
	checks := ReviewMarkup([]byte(`<!doctype html>
		<META content="WordPress 97.31.41-abc" NAME="Generator">
		<SCRIPT SRC="HTTP://private.test/private.js?token=private"></SCRIPT>
		<link rel="alternate stylesheet" href="http://private.test/private.css">
		<form action="http&#58;//private.test/" METHOD="Get">
			<input name="private" type="PASSWORD" value="private">
			<input type="password" name="private">
		</form>`))
	want := map[string]string{
		"markup.sample": "info", "markup.password-get": "medium", "markup.http-form": "medium",
		"markup.http-resource": "low", "markup.wp-generator": "info",
	}
	for _, check := range checks {
		if check.Level != want[check.ID] || check.Title == "" || check.Evidence == "" || check.Verify == "" ||
			(check.ID != "markup.sample" && check.Fix == "") {
			t.Fatalf("unexpected or incomplete check %+v", check)
		}
		delete(want, check.ID)
	}
	if len(want) > 0 {
		t.Fatal("missing", want)
	}
	data, err := json.Marshal(checks)
	if err != nil || strings.Contains(string(data), "private") || strings.Contains(string(data), "97.31") {
		t.Fatal("unsafe markup summary")
	}
}

func TestReviewMarkupScope(t *testing.T) {
	for _, tc := range []struct{ html, level, issue string }{
		{"", "unknown", ""},
		{"plain text", "unknown", ""},
		{`<script src="http://example.test/unfinished"`, "unknown", ""},
		{`<form><input type=password name=p></form>`, "info", "markup.password-get"},
		{`<form method=post action=" http://example.test/ "><input type=password name=p></form>`, "info", "markup.http-form"},
		{`<form method=dialog action="http://example.test/"><input type=password name=p></form>`, "info", ""},
		{`<form method=get><input type=password><input disabled type=password name=p><input type=password name=p form=other></form>`, "info", ""},
		{`<form><fieldset disabled><fieldset></fieldset><input type=password name=p></fieldset></form>`, "info", ""},
		{`<form></form><input type=password name=p>`, "info", ""},
		{`<form method=post><form method=get><input type=password name=p>`, "info", ""},
		{`<form method=post><input type=password name=p></form><form method=get><input name=q></form>`, "info", ""},
		{`<form action="http://"><input type="text"></form>`, "info", ""},
		{`<script src="https://example.test"></script><script src="//example.test"></script>`, "info", ""},
		{`<script src="https://example.test" src="http://example.test"></script>`, "info", ""},
		{`<link href="http://example.test" rel="stylesheet2"><a href="http://example.test">`, "info", ""},
		{`<link href="http://example.test" rel="alternate STYLESHEET"/>`, "info", "markup.http-resource"},
		{`<meta content="NotWordPress 1.0" name="generator"><meta content="WordPress" name="generator">`, "info", ""},
		{`<p>WordPress 1.0</p><!-- <meta name=generator content="WordPress 1.0"> -->`, "info", ""},
		{`<script>let a = '<form action="http://example.test/">';</script>`, "info", ""},
		{`<p><template><template></template><script src="http://example.test"></script></template>`, "info", ""},
		{`<p>` + strings.Repeat("x", MarkupLimit-10) + `<form action="http://example.test/">`, "info", ""},
	} {
		checks := ReviewMarkup([]byte(tc.html))
		if len(checks) == 0 || checks[0].ID != "markup.sample" || checks[0].Level != tc.level ||
			(tc.issue == "" && len(checks) != 1) || (tc.issue != "" && (len(checks) != 2 || checks[1].ID != tc.issue)) {
			t.Errorf("%q => %+v", tc.html[:min(120, len(tc.html))], checks)
		}
	}
}
