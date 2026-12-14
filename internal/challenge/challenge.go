// Package challenge implements a proof-of-work browser check (like
// Cloudflare's "Checking your browser" page). Real browsers solve a small
// SHA-256 puzzle in JavaScript in under a second; bots that don't run JS — the
// bulk of HTTP floods — never get a clearance cookie, and those that do must
// spend CPU per IP, which makes floods expensive.
package challenge

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"html/template"
	"math/bits"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	CookieName = "__sw_clr"
	VerifyPath = "/__shield/verify"
	nonceTTL   = 5 * time.Minute
)

type Issuer struct {
	mu        sync.RWMutex
	secret    []byte
	Clearance time.Duration
}

// SetSecret switches the signing key (cluster nodes take the controller's so
// a visitor cleared on one server is cleared on all of them).
func (i *Issuer) SetSecret(secret string) {
	if secret == "" {
		return
	}
	i.mu.Lock()
	i.secret = []byte(secret)
	i.mu.Unlock()
}

// Secret returns the current key (the controller shares it with nodes).
func (i *Issuer) Secret() string {
	i.mu.RLock()
	defer i.mu.RUnlock()
	return string(i.secret)
}

func NewIssuer(secret string) *Issuer {
	k := []byte(secret)
	if len(k) == 0 {
		b := make([]byte, 32)
		rand.Read(b)
		k = []byte(hex.EncodeToString(b))
	}
	return &Issuer{secret: k, Clearance: 30 * time.Minute}
}

func (i *Issuer) mac(parts ...string) string {
	i.mu.RLock()
	m := hmac.New(sha256.New, i.secret)
	i.mu.RUnlock()
	m.Write([]byte(strings.Join(parts, "|")))
	return hex.EncodeToString(m.Sum(nil))
}

// Cleared reports whether the request carries a valid clearance cookie for
// this tenant and client IP.
func (i *Issuer) Cleared(r *http.Request, tenant, ip string) bool {
	c, err := r.Cookie(CookieName)
	if err != nil {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(c.Value)
	if err != nil {
		return false
	}
	exp, sig, ok := strings.Cut(string(raw), ".")
	if !ok {
		return false
	}
	ts, err := strconv.ParseInt(exp, 10, 64)
	if err != nil || time.Now().Unix() > ts {
		return false
	}
	return hmac.Equal([]byte(sig), []byte(i.mac("clr", tenant, ip, exp)))
}

// Serve writes the challenge page.
func (i *Issuer) Serve(w http.ResponseWriter, r *http.Request, tenant, ip string, difficulty int) {
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	nonce := ts + "." + i.mac("nonce", tenant, ip, ts, strconv.Itoa(difficulty))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Options", "DENY")
	w.WriteHeader(http.StatusServiceUnavailable) // search engines retry later instead of indexing this page
	page.Execute(w, map[string]any{
		"Nonce":      nonce,
		"Difficulty": difficulty,
		"Return":     r.URL.RequestURI(),
		"Host":       r.Host,
		"Verify":     VerifyPath,
	})
}

// Verify handles the form POST from the challenge page.
func (i *Issuer) Verify(w http.ResponseWriter, r *http.Request, tenant, ip string, difficulty int) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	nonce, counter, ret := r.PostForm.Get("nonce"), r.PostForm.Get("counter"), r.PostForm.Get("return")
	if !strings.HasPrefix(ret, "/") || strings.HasPrefix(ret, "//") || strings.HasPrefix(ret, "/\\") {
		ret = "/"
	}
	ts, sig, ok := strings.Cut(nonce, ".")
	t, err := strconv.ParseInt(ts, 10, 64)
	if !ok || err != nil || time.Since(time.Unix(t, 0)) > nonceTTL ||
		!hmac.Equal([]byte(sig), []byte(i.mac("nonce", tenant, ip, ts, strconv.Itoa(difficulty)))) ||
		len(counter) > 20 || !SolutionValid(nonce, counter, difficulty) {
		// Expired or wrong: show a fresh challenge.
		http.Redirect(w, r, ret, http.StatusSeeOther)
		return
	}
	exp := strconv.FormatInt(time.Now().Add(i.Clearance).Unix(), 10)
	val := base64.RawURLEncoding.EncodeToString([]byte(exp + "." + i.mac("clr", tenant, ip, exp)))
	http.SetCookie(w, &http.Cookie{
		Name: CookieName, Value: val, Path: "/", HttpOnly: true,
		Secure:   r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https",
		SameSite: http.SameSiteLaxMode, MaxAge: int(i.Clearance.Seconds()),
	})
	http.Redirect(w, r, ret, http.StatusSeeOther)
}

// SolutionValid checks sha256(nonce + ":" + counter) has `difficulty` leading zero bits.
func SolutionValid(nonce, counter string, difficulty int) bool {
	sum := sha256.Sum256([]byte(nonce + ":" + counter))
	z := 0
	for _, b := range sum {
		if b == 0 {
			z += 8
			continue
		}
		z += bits.LeadingZeros8(b)
		break
	}
	return z >= difficulty
}

// Solve is used by tests (and is what the browser JS does).
func Solve(nonce string, difficulty int) string {
	for n := 0; ; n++ {
		c := strconv.Itoa(n)
		if SolutionValid(nonce, c, difficulty) {
			return c
		}
	}
}

var page = template.Must(template.New("c").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex">
<title>Just a moment…</title>
<style>
body{margin:0;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#f6f7f9;color:#1d2330;display:flex;min-height:100vh;align-items:center;justify-content:center}
.card{background:#fff;border:1px solid #e3e6ec;border-radius:12px;padding:36px 40px;max-width:440px;width:calc(100% - 48px);box-shadow:0 2px 10px rgba(0,0,0,.04)}
h1{font-size:22px;margin:0 0 8px}p{color:#5b6475;line-height:1.5;margin:0 0 20px}
.bar{height:6px;background:#eef0f4;border-radius:3px;overflow:hidden}
.bar i{display:block;height:100%;width:30%;background:#2f6feb;border-radius:3px;animation:s 1.1s ease-in-out infinite}
@keyframes s{0%{margin-left:-30%}100%{margin-left:100%}}
small{display:block;margin-top:22px;color:#8a92a3;font-size:12px}
</style></head><body><div class="card">
<h1>Checking your browser</h1>
<p>{{.Host}} is making sure your connection is secure. This takes a second.</p>
<div class="bar"><i></i></div>
<noscript><p style="margin-top:16px;color:#b42318">Please enable JavaScript to continue.</p></noscript>
<form id="f" method="POST" action="{{.Verify}}">
<input type="hidden" name="nonce" value="{{.Nonce}}">
<input type="hidden" name="return" value="{{.Return}}">
<input type="hidden" name="counter" id="c">
</form>
<small>Protected by Shieldwall</small>
</div>
<script>
(function(){
var K=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
var W=new Int32Array(64);
function sha(s){ // returns first word of sha256 of ASCII string s
 var l=s.length,n=((l+9+63)>>6)<<4,m=new Int32Array(n),i;
 for(i=0;i<l;i++)m[i>>2]|=s.charCodeAt(i)<<(24-(i&3)*8);
 m[l>>2]|=0x80<<(24-(l&3)*8);m[n-1]=l*8;
 var h0=0x6a09e667,h1=0xbb67ae85,h2=0x3c6ef372,h3=0xa54ff53a,h4=0x510e527f,h5=0x9b05688c,h6=0x1f83d9ab,h7=0x5be0cd19;
 for(var j=0;j<n;j+=16){
  var a=h0,b=h1,c=h2,d=h3,e=h4,f=h5,g=h6,h=h7,t;
  for(i=0;i<64;i++){
   if(i<16)W[i]=m[j+i];else{var x=W[i-15],y=W[i-2];
    W[i]=(((x>>>7|x<<25)^(x>>>18|x<<14)^(x>>>3))+W[i-7]+((y>>>17|y<<15)^(y>>>19|y<<13)^(y>>>10))+W[i-16])|0;}
   var t1=(h+((e>>>6|e<<26)^(e>>>11|e<<21)^(e>>>25|e<<7))+((e&f)^(~e&g))+K[i]+W[i])|0;
   var t2=(((a>>>2|a<<30)^(a>>>13|a<<19)^(a>>>22|a<<10))+((a&b)^(a&c)^(b&c)))|0;
   h=g;g=f;f=e;e=(d+t1)|0;d=c;c=b;b=a;a=(t1+t2)|0;}
  h0=(h0+a)|0;h1=(h1+b)|0;h2=(h2+c)|0;h3=(h3+d)|0;h4=(h4+e)|0;h5=(h5+f)|0;h6=(h6+g)|0;h7=(h7+h)|0;}
 return [h0,h1];
}
var nonce={{.Nonce}},diff={{.Difficulty}},k=0;
function ok(w){ // leading zero bits across first 64 bits
 var z=Math.clz32(w[0]);if(z===32)z+=Math.clz32(w[1]);return z>=diff;}
function step(){
 var end=k+20000;
 for(;k<end;k++){if(ok(sha(nonce+":"+k))){document.getElementById("c").value=k;document.getElementById("f").submit();return;}}
 setTimeout(step,0);
}
setTimeout(step,50);
})();
</script></body></html>`))
