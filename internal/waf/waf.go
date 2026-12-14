// Package waf is a dependency-free, anomaly-scoring web application firewall.
//
// It follows the OWASP Core Rule Set approach: every rule that matches adds to
// a score, and the request is blocked once the score reaches the tenant's
// threshold (default 5). Critical rules score 5 (block alone); weaker signals
// score 2–3 so it takes more than one to block. Inputs are normalized first
// (repeated URL decoding, HTML entities, SQL comments, case, whitespace) so
// common evasion tricks don't slip past the patterns.
package waf

import (
	"html"
	"net/url"
	"regexp"
	"strings"
)

type Target int

const (
	TPath Target = 1 << iota
	TQuery
	TBody
	TCookie
	TUserAgent
	THeaders // referer, x-forwarded-host, etc.
	TRaw     // raw (undecoded) query string, for encoding-based attacks
)

const TArgs = TPath | TQuery | TBody | TCookie

type Rule struct {
	ID       string
	Category string
	Desc     string
	Score    int
	Targets  Target
	rx       *regexp.Regexp
}

func r(id, cat, desc string, score int, t Target, pattern string) Rule {
	return Rule{ID: id, Category: cat, Desc: desc, Score: score, Targets: t, rx: regexp.MustCompile(pattern)}
}

// Rules is the built-in rule set. Patterns run on normalized, lowercased text.
var Rules = []Rule{
	// --- SQL injection ---
	r("sqli-001", "sqli", "UNION-based SQL injection", 5, TArgs,
		`\bunion\b(\s+(all|distinct))?\s+select\b`),
	r("sqli-002", "sqli", "Tautology (OR 1=1 style)", 5, TArgs,
		`['"\x60)]\s*(or|and|\|\||&&)\s*['"\x60(]?\s*([0-9a-z_]+)\s*['"\x60]?\s*(=|<>|!=|like)\s*['"\x60(]?\s*([0-9a-z_]+)`),
	r("sqli-003", "sqli", "Stacked query / statement after quote", 5, TArgs,
		`['"\x60]\s*;\s*(drop|delete|insert|update|alter|create|truncate|exec|declare|shutdown)\b`),
	r("sqli-004", "sqli", "Time-based blind injection", 5, TArgs,
		`\b(sleep\s*\(\s*\d|benchmark\s*\(|pg_sleep\s*\(|waitfor\s+delay\s+')`),
	r("sqli-005", "sqli", "Schema enumeration", 5, TArgs,
		`\b(information_schema|sys\.(objects|tables|columns)|pg_catalog|sqlite_master|mysql\.user)\b`),
	r("sqli-006", "sqli", "SQL comment after quote (login bypass)", 5, TArgs,
		`['"\x60]\s*(--|#)`),
	r("sqli-007", "sqli", "Dangerous SQL functions", 4, TArgs,
		`\b(load_file|into\s+(out|dump)file|xp_cmdshell|sp_executesql|extractvalue|updatexml)\s*\(?`),
	r("sqli-008", "sqli", "SELECT ... FROM pattern", 3, TQuery|TBody|TCookie,
		`\bselect\b.{1,100}\bfrom\b`),

	// --- Cross-site scripting ---
	r("xss-001", "xss", "Script tag", 5, TArgs|THeaders,
		`<\s*/?\s*script\b`),
	r("xss-002", "xss", "Inline event handler", 5, TArgs|THeaders,
		`<[^>]*\bon(error|load|click|mouseover|focus|blur|submit|toggle|animationstart|pointer\w+)\s*=`),
	r("xss-003", "xss", "javascript: / vbscript: URI", 5, TArgs|THeaders,
		`\b(javascript|vbscript|livescript)\s*:`),
	r("xss-004", "xss", "Dangerous HTML elements", 4, TArgs,
		`<\s*(iframe|object|embed|svg|math|base|meta|link|form)\b`),
	r("xss-005", "xss", "JS sinks", 3, TArgs,
		`\b(document\.(cookie|domain|write)|window\.location|eval\s*\(|settimeout\s*\(|string\.fromcharcode|alert\s*\(|prompt\s*\(|confirm\s*\()`),
	r("xss-006", "xss", "data:text/html URI", 4, TArgs,
		`data\s*:\s*text/html`),

	// --- Path traversal / local file inclusion ---
	r("lfi-001", "lfi", "Directory traversal", 5, TArgs,
		`(\.\.[/\\]){2,}|[/\\]\.\.[/\\]`),
	r("lfi-002", "lfi", "Sensitive OS files", 5, TArgs,
		`(/etc/(passwd|shadow|hosts|group)|/proc/self/|c:\\windows\\|boot\.ini|win\.ini)`),
	r("lfi-003", "lfi", "PHP wrappers", 5, TArgs,
		`\b(php|zip|phar|expect|data|glob|file)://`),

	// --- Remote code / command injection ---
	r("rce-001", "rce", "Shell command chaining", 5, TQuery|TBody|TCookie,
		`(;|\||&&|\$\(|\x60)\s*(cat|ls|id|whoami|uname|wget|curl|nc|ncat|bash|sh|python[0-9.]*|perl|php|powershell|cmd(\.exe)?)\b`),
	r("rce-002", "rce", "Log4Shell / JNDI lookup", 5, TArgs|TUserAgent|THeaders,
		`\$\{\s*(jndi|env|sys|lower|upper|date|::-)`),
	r("rce-003", "rce", "Server-side template injection", 5, TQuery|TBody,
		`(\{\{\s*[^}]*(__class__|config|self|request|7\s*\*\s*7)[^}]*\}\}|\$\{\s*7\s*\*\s*7\s*\}|<%=)`),
	r("rce-004", "rce", "PHP code injection", 5, TQuery|TBody|TCookie,
		`<\?php|\b(system|passthru|shell_exec|proc_open|popen|assert|base64_decode)\s*\(`),
	r("rce-005", "rce", "Shellshock", 5, TUserAgent|THeaders|TCookie,
		`\(\s*\)\s*\{\s*:;\s*\}\s*;`),
	r("ssrf-001", "ssrf", "Cloud metadata endpoint", 5, TArgs,
		`(169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200)`),

	// --- Probing for sensitive files ---
	r("scan-001", "scanner", "Secrets / VCS / backup files", 5, TPath,
		`(/\.(env|git|svn|hg|aws|ssh|htpasswd|ds_store)(/|$)|\.(bak|old|sql|swp)$|/wp-config\.php|/config\.php\.bak)`),
	r("scan-002", "scanner", "Common exploit endpoints", 3, TPath,
		`(/phpmyadmin|/cgi-bin/|/vendor/phpunit|/solr/admin|/actuator/(env|heapdump)|/\.well-known/security\.txt\.php|/boaform/|/hnap1)`),
	r("scan-003", "scanner", "Known attack tool user-agent", 5, TUserAgent,
		`\b(sqlmap|nikto|nmap|masscan|zgrab|acunetix|nessus|openvas|wpscan|dirbuster|gobuster|ffuf|nuclei|havij|w3af|jaeles|commix|xsstrike)\b`),

	// --- Protocol abuse ---
	r("proto-001", "protocol", "CRLF / header injection", 5, TRaw,
		`(%(25)?0d|%(25)?0a)+(%20|\+)*[a-z-]+(%20|\+)*(:|%3a)`),
	r("proto-002", "protocol", "Null byte", 4, TArgs,
		`\x00`),
}

// Input is everything the WAF inspects from one request.
type Input struct {
	Path      string
	RawQuery  string
	Body      []byte // first N bytes only
	BodyType  string // content-type
	Cookie    string
	UserAgent string
	Headers   []string // other header values worth scanning
}

type Match struct {
	RuleID   string `json:"rule_id"`
	Category string `json:"category"`
	Desc     string `json:"desc"`
	Score    int    `json:"score"`
	Where    string `json:"where"`
}

type Result struct {
	Score   int
	Matches []Match
}

// Inspect scores a request. disabled lets tenants switch off noisy rules.
func Inspect(in Input, disabled func(string) bool) Result {
	fields := []struct {
		t    Target
		name string
		val  string
	}{
		{TPath, "path", normalize(in.Path)},
		{TQuery, "query", normalize(in.RawQuery)},
		{TCookie, "cookie", normalize(in.Cookie)},
		{TUserAgent, "user-agent", normalize(in.UserAgent)},
		{TRaw, "query", strings.ToLower(in.RawQuery)},
	}
	if len(in.Body) > 0 && !isBinary(in.BodyType) {
		fields = append(fields, struct {
			t    Target
			name string
			val  string
		}{TBody, "body", normalize(string(in.Body))})
	}
	for _, h := range in.Headers {
		if h != "" {
			fields = append(fields, struct {
				t    Target
				name string
				val  string
			}{THeaders, "header", normalize(h)})
		}
	}

	var res Result
	for i := range Rules {
		rule := &Rules[i]
		if disabled != nil && disabled(rule.ID) {
			continue
		}
		for _, f := range fields {
			if rule.Targets&f.t == 0 || f.val == "" {
				continue
			}
			if rule.rx.MatchString(f.val) {
				res.Score += rule.Score
				res.Matches = append(res.Matches, Match{rule.ID, rule.Category, rule.Desc, rule.Score, f.name})
				break // count each rule once per request
			}
		}
	}
	return res
}

var (
	sqlComment = regexp.MustCompile(`/\*.*?\*/`)
	spaces     = regexp.MustCompile(`[\s\x0b\x0c]+`)
)

// normalize defeats common encodings: multiple URL-encoding layers, '+' for
// space, HTML entities, inline SQL comments, mixed case and odd whitespace.
func normalize(s string) string {
	if s == "" {
		return ""
	}
	for i := 0; i < 3; i++ {
		d, err := url.QueryUnescape(strings.ReplaceAll(s, "%u00", "%"))
		if err != nil {
			d, err = url.PathUnescape(s)
			if err != nil {
				break
			}
		}
		if d == s {
			break
		}
		s = d
	}
	s = html.UnescapeString(s)
	s = strings.ToLower(s)
	s = sqlComment.ReplaceAllString(s, " ")
	s = strings.ReplaceAll(s, "\\'", "'")
	s = spaces.ReplaceAllString(s, " ")
	return s
}

func isBinary(ct string) bool {
	ct = strings.ToLower(ct)
	return strings.HasPrefix(ct, "image/") || strings.HasPrefix(ct, "video/") ||
		strings.HasPrefix(ct, "audio/") || strings.Contains(ct, "octet-stream") ||
		strings.Contains(ct, "zip") || strings.Contains(ct, "pdf")
}
