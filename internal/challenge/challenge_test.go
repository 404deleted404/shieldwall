package challenge

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestFlow(t *testing.T) {
	is := NewIssuer("secret")
	w := httptest.NewRecorder()
	is.Serve(w, httptest.NewRequest("GET", "/page?x=1", nil), "t1", "1.2.3.4", 12)
	if w.Code != 503 || !strings.Contains(w.Body.String(), "Checking your browser") {
		t.Fatalf("challenge page: %d", w.Code)
	}
	body := w.Body.String()
	i := strings.Index(body, `name="nonce" value="`) + len(`name="nonce" value="`)
	nonce := body[i : i+strings.Index(body[i:], `"`)]
	counter := Solve(nonce, 12)

	post := func(ip, ctr string) *httptest.ResponseRecorder {
		f := url.Values{"nonce": {nonce}, "counter": {ctr}, "return": {"/page?x=1"}}
		r := httptest.NewRequest("POST", VerifyPath, strings.NewReader(f.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		is.Verify(w, r, "t1", ip, 12)
		return w
	}
	// wrong answer and wrong IP get no cookie
	if len(post("1.2.3.4", "999999999").Result().Cookies()) != 0 {
		t.Fatal("bad solution accepted")
	}
	if len(post("9.9.9.9", counter).Result().Cookies()) != 0 {
		t.Fatal("nonce accepted from a different IP")
	}
	res := post("1.2.3.4", counter)
	cs := res.Result().Cookies()
	if len(cs) != 1 || res.Header().Get("Location") != "/page?x=1" {
		t.Fatalf("expected clearance cookie + redirect, got %v %s", cs, res.Header().Get("Location"))
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.AddCookie(cs[0])
	if !is.Cleared(r, "t1", "1.2.3.4") {
		t.Fatal("cookie not accepted")
	}
	if is.Cleared(r, "t1", "5.5.5.5") || is.Cleared(r, "t2", "1.2.3.4") {
		t.Fatal("cookie must be bound to IP and site")
	}
	_ = http.StatusOK
}

func TestOpenRedirectBlocked(t *testing.T) {
	is := NewIssuer("s")
	f := url.Values{"nonce": {"x"}, "counter": {"1"}, "return": {"//evil.com"}}
	r := httptest.NewRequest("POST", VerifyPath, strings.NewReader(f.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	is.Verify(w, r, "t", "1.1.1.1", 8)
	if w.Header().Get("Location") != "/" {
		t.Fatalf("open redirect: %s", w.Header().Get("Location"))
	}
}
