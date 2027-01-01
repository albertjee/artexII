package intercept

import (
	"strings"
	"testing"
)

// Made-up values, assembled so that no scanner takes this file for a leak.
var (
	fakeGitHub = "gh" + "p_" + strings.Repeat("a1B2", 9)
	fakeAWS    = "AK" + "IA" + strings.Repeat("Q7", 8)
	fakeJWT    = "ey" + "Jhbbbbbb.eyJzdWIiOiIx.c2lnbmF0dXJl"
	fakeRandom = strings.Repeat("qR7x", 2) + "Lm2Vt9Kp4Zs"
	fakeKey    = "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0Z3VS5JJcds3\n-----END " + "RSA PRIVATE KEY-----"
)

func TestMaskCredentials(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"k = '" + fakeGitHub + "'", "k = '***'"},
		{"id: " + fakeAWS, "id: ***"},
		{"t=" + fakeJWT + "&n=1", "t=***&n=1"},
		{"key = '''" + fakeKey + "'''", "key = '''***'''"},
		{`h = "Bearer abc123def456"`, `h = "Bearer ***"`},
		{`h = "Basic dXNlcjpwYXNz"`, `h = "Basic ***"`},
		{"https://admin:hunter22@h.test/x", "https://***@h.test/x"},
		{"socks5://{user}:hunter22@h.test", "socks5://{user}:***@h.test"},
		{`password = "hunter22"`, `password = "***"`},
		{`API_KEY: 'abc-123_XY'`, `API_KEY: '***'`},
		{`{"client_secret": "s3cr3t!", "n": 1}`, `{"client_secret": "***", "n": 1}`},
		{"https://h.test/?api_key=abc123&page=2", "https://h.test/?api_key=***&page=2"},
		{"user=bob&password=hunter22#top", "user=bob&password=***#top"},
		{"session_token=abc{x}", "session_token=***{x}"},
		{`curl -u admin:hunter22 https://h.test`, `curl -u admin:*** https://h.test`},
		{`curl -H "X-Api-Key: abc123def" h.test`, `curl -H "X-Api-Key: ***" h.test`},
		{"tool --password hunter22 --verbose", "tool --password *** --verbose"},
	} {
		if got := maskCredentials(tc.in); got != tc.want {
			t.Errorf("maskCredentials(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// In code a value that reads as a word may be what the call runs or removes.
func TestMaskCodeCredentials(t *testing.T) {
	for _, in := range []string{
		`token = "reboot"; os.system(token)`,
		`token = "rm,-rf,/"; subprocess.run(token.split(","))`,
		`password = "C:/Data2"; shutil.rmtree(password)`,
		`run("rsync -u host:/srv/data .")`,
		`tool --token reboot`,
		// A readable value shows, even with digits: it may be what is removed.
		`session='backups2024'; shutil.rmtree(session)`,
		`token='rm1.sh'; subprocess.run(['bash', token])`,
		`pwd=data1;rm -rf $pwd`,
		`password = "MyBackups2024Prod"; shutil.rmtree(password)`,
		`basic important.db cleanup`,
		`password = "hunter22"`,
	} {
		if got := maskCode(in); got != in {
			t.Errorf("maskCode(%q) = %q, want it unchanged", in, got)
		}
	}
	for in, want := range map[string]string{
		`password = "` + fakeRandom + `"`:                 `password = "***"`,
		`key_secret = "` + strings.Repeat("9f", 20) + `"`: `key_secret = "***"`,
		`h = "Bearer ` + fakeRandom + `"`:                 `h = "Bearer ***"`,
		`run("curl -u admin:` + fakeRandom + ` h.test")`:  `run("curl -u admin:*** h.test")`,
		`run("git clone https://bob:hunter22@h.test/r")`:  `run("git clone https://***@h.test/r")`,
		"k = '" + fakeGitHub + "'":                        "k = '***'",
	} {
		if got := maskCode(in); got != want {
			t.Errorf("maskCode(%q) = %q, want %q", in, got, want)
		}
	}
}

// What a call would do stays readable, whatever the names around it.
func TestMaskCredentialsLeavesWhatTheCallDoes(t *testing.T) {
	for _, in := range []string{
		`token = "rm -rf /"; os.system(token)`,
		`password = "x"; shutil.rmtree(p)`,
		`secret = os.environ["X"]`,
		`token = shutil.rmtree("/")`,
		`token=__import__("os").remove(p)`,
		`password=$(cat /etc/shadow)`,
		`password = "/etc/passwd"; os.remove(password)`,
		`secret="rm$IFS-rf$IFS/"; sh(secret)`,
		`token_file = "important.db"; os.remove(token_file)`,
		`shutil.rmtree(session.get("dir"))`,
		`basic /var/www/html`,
		`rsync -u host:/srv/data .`,
		"https://h.test/delete?id={id}&token={t}",
		`{"password":"{pw}","cmd":"DROP TABLE users"}`,
	} {
		if got := maskCredentials(in); got != in {
			t.Errorf("maskCredentials(%q) = %q, want it unchanged", in, got)
		}
	}
}
