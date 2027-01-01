package server

import (
	"strings"
	"testing"
)

func redactText(t *testing.T, in string) string {
	t.Helper()
	r := newExportRedactor(t.Context(), nil)
	r.scan(in)
	return r.text(in)
}

// --password=X already counted as a name=value pair; it is here so that it stays so.
func TestExportRedactorCommandPasswords(t *testing.T) {
	for _, c := range []struct{ in, secret, keep string }{
		{"tool --password probeLong1 --host KEEP", "probeLong1", "--host KEEP"},
		{"tool --password=probeEquals2 KEEP", "probeEquals2", "KEEP"},
		{"tool --db-passwd 'probe quoted 3' KEEP", "probe quoted 3", "KEEP"},
		{`{"command":"tool --password \"probeEscaped4\" KEEP"}`, "probeEscaped4", "KEEP"},
		{"tool --pass letmein", "letmein", "tool --pass"},
		{"KEEP\nENV DB_PASSWORD probeEnv5", "probeEnv5", "ENV DB_PASSWORD"},
		{"setenv SMTP_PASS probeEnv6; KEEP", "probeEnv6", "; KEEP"},
		{"mysql -u root -pprobeMysql7 -h KEEP", "probeMysql7", "-h KEEP"},
		{"mariadb-dump -pprobeMaria8 KEEP", "probeMaria8", "KEEP"},
		{"/usr/bin/mysqladmin -u root -p'probeMysqlQ9' KEEP", "probeMysqlQ9", "KEEP"},
		{"sshpass -p probeSsh10 ssh -p 2222 root@KEEP", "probeSsh10", "ssh -p 2222 root@KEEP"},
		{"sshpass -pprobeSsh11 scp KEEP", "probeSsh11", "KEEP"},
		{"hydra -l admin -p probeHydra12 ssh://KEEP", "probeHydra12", "ssh://KEEP"},
		{"nxc smb 10.0.0.5 -u admin -p 'probeNxc13!' --shares KEEP", "probeNxc13!", "--shares KEEP"},
		{"netexec winrm host -u a -p probeNxc14 KEEP", "probeNxc14", "KEEP"},
		{"crackmapexec smb host -u a -p password KEEP", "-p password", "KEEP"},
		{"- name: DB_PASSWORD\n  value: probeYaml15\n- name: KEEP", "probeYaml15", "- name: KEEP"},
		{"env:\r\n  - name: \"API_TOKEN\"\r\n    value: \"probe yaml 16\"\r\nKEEP", "probe yaml 16", "KEEP"},
		{"name: client-secret\nvalue: probe,Yaml 17 end\nKEEP", "Yaml 17 end", "KEEP"},
	} {
		if got := redactText(t, c.in); strings.Contains(got, c.secret) || !strings.Contains(got, c.keep) {
			t.Errorf("%q: got %q", c.in, got)
		}
	}
	// A password found in a command is removed where it is repeated.
	got := redactText(t, "hydra -l admin -p probeRepeat18 ssh://h\nlogged in with probeRepeat18")
	if strings.Contains(got, "probeRepeat18") {
		t.Errorf("repeated password kept: %q", got)
	}
}

func TestExportRedactorKeepsOtherFlags(t *testing.T) {
	for _, in := range []string{
		"nmap -p 22,80,443 10.0.0.5",
		"nmap -p- -sV 10.0.0.5",
		"masscan -p8080 10.0.0.0/24",
		"ssh -p 2222 root@host",
		"docker run -p 8080:80 nginx",
		"docker run --name mysql -p3306:3306 mysql",
		"mysql found with nmap -p3306 10.0.0.5",
		"mysql -u root -p appdb",
		"mysql -h db -P 3306 -u root",
		"hydra -L users.txt -P list.txt ssh://host",
		"psql -h db -p 5432",
		"tool --password-file /etc/tool/pw",
		"docker login --password-stdin registry",
		"curl --cookie-jar jar.txt http://host/",
		"pg_dump --no-password appdb",
		"tool --bypass waf",
		"The --password flag is accepted on the command line",
		"DB_PASSWORD is exposed to every container",
		"DB_PASSWORD environment variable",
		"tool --password $DB_PASSWORD --user app",
		"- name: LOG_LEVEL\n  value: debug",
		"- name: DB_PASSWORD\n  valueFrom:\n    fieldRef: app",
	} {
		if got := redactText(t, in); got != in {
			t.Errorf("%q: got %q", in, got)
		}
	}
}

// A target chooses its cookie values, and the client sends them back.
func TestExportRedactorCookieWordsStayElsewhere(t *testing.T) {
	const prose = "KEEP: a vulnerability in SQL injection handling lets Administrator reach app.example.test."
	for _, head := range []string{
		"Set-Cookie: sid=vulnerability; Path=/",
		"Set-Cookie: sid=%76ulnerability",
		"Set-Cookie: sid=vulnerability+",
		"Set-Cookie: sid=\"SQL injection\"",
		"Set-Cookie: sid=Administrator",
		"Set-Cookie: sid=app.example.test",
		"Set-Cookie: a=b1; token=vulnerability",
		"Cookie: sid=vulnerability",
		"we got Set-Cookie: sid=vulnerability back",
		"we got Set-Cookie: a=b1; token=vulnerability back",
		"curl -b 'sid=vulnerability' http://h/",
		"Set-Cookie: sid=vulnerability\nquoted as session=vulnerability",
	} {
		for _, in := range []string{head + "\n\n" + prose, prose + "\n\n" + head} {
			got := redactText(t, in)
			if !strings.Contains(got, prose) || !strings.Contains(got, "[REDACTED]") {
				t.Errorf("%q: got %q", in, got)
			}
		}
	}
	for _, value := range []string{"setCk%2Fsecret9", "ckSecret+one/abc=", "xKjQpLmNzRt", "550e8400-e29b-41d4-a716-446655440000"} {
		got := redactText(t, "Set-Cookie: sid="+value+"\nreplayed "+value+" KEEP")
		if strings.Contains(got, value) || !strings.Contains(got, "KEEP") {
			t.Errorf("token %q: got %q", value, got)
		}
	}
}
