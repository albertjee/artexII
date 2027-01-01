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
		{"netexec winrm host -u a -p probeNxc14 -x KEEP", "probeNxc14", "-x KEEP"},
		{"crackmapexec smb host -u a -p password -x KEEP", "-p password", "-x KEEP"},
		{"tool --password CorrectHorse 10.0.0.5", "CorrectHorse", "10.0.0.5"},
		{"tool --password letmein appdb", "letmein", "appdb"},
		{"DB_PASSWORD CorrectHorse appdb", "CorrectHorse", "appdb"},
		{"mysql -u root -p'$ecret99x' KEEP", "ecret99x", "KEEP"},
		{"mysql -u root -p\"$ecret98x!\" KEEP", "ecret98x", "KEEP"},
		{"tool --password '#Pass97x' KEEP", "Pass97x", "KEEP"},
		{"evil-winrm -i host -u a -p probeEvil19 KEEP", "probeEvil19", "KEEP"},
		{"medusa -h host -u a -p probeMedusa20 KEEP", "probeMedusa20", "KEEP"},
		{"smbmap -H host -u a -p probeSmbmap21 KEEP", "probeSmbmap21", "KEEP"},
		{"certipy find -u a@d -p probeCertipy22 KEEP", "probeCertipy22", "KEEP"},
		{"bloodhound-python -d KEEP -u a -p probeBlood23", "probeBlood23", "KEEP"},
		{"cme smb host -u a -p probeCme24 -x KEEP", "probeCme24", "-x KEEP"},
		{"name: DB_PASSWORD\nvalue: \"pa #ss99tail\" # KEEP", "ss99tail", "# KEEP"},
		{"- name: DB_PASSWORD\n  value: |-\n    probeBlock25\n\n    probeBlock26\n- name: KEEP", "probeBlock2", "- name: KEEP"},
		{"- name: DB_PASSWORD\n  value: >\n    probeFold27\n  other: KEEP", "probeFold27", "other: KEEP"},
		{"- name: DB_PASSWORD\n  value: probeYaml15\n- name: KEEP", "probeYaml15", "- name: KEEP"},
		{"env:\r\n  - name: \"API_TOKEN\"\r\n    value: \"probe yaml 16\"\r\nKEEP", "probe yaml 16", "KEEP"},
		{"name: client-secret\nvalue: probe,Yaml 17 end\nKEEP", "Yaml 17 end", "KEEP"},
		// ssh, scp and docker as a module or an argument, not as another program.
		{"nxc ssh 10.0.0.5 -u root -p Zq9secret!x", "Zq9secret!x", "nxc ssh 10.0.0.5 -u root -p"},
		{"netexec ssh h -u root -p probeNx30 -x KEEP", "probeNx30", "-x KEEP"},
		{"crackmapexec ssh h -u root -p probeNx31 -x KEEP", "probeNx31", "-x KEEP"},
		{"medusa -h KEEP -M ssh -u root -p probeMed32", "probeMed32", "KEEP"},
		{"hydra -t 4 KEEP ssh -l root -p probeHyd33", "probeHyd33", "KEEP ssh -l root"},
		{"hydra -l docker -p probeHyd34 KEEP", "probeHyd34", "KEEP"},
		{"certipy find -u a@b -password probeCert35 KEEP", "probeCert35", "-password [REDACTED] KEEP"},
		{"certipy auth -pfx f.pfx -p probeCert36 KEEP", "probeCert36", "-pfx f.pfx -p [REDACTED] KEEP"},
		{"nxc smb h -u a -p one two 'three x' --shares", "two", "--shares"},
		{"nxc smb h -u a -p one two 'three x' --shares", "three x", "--shares"},
		{"nxc smb h -u a -p probeA37 probeB38 2>out.txt KEEP", "probeB38", "2>out.txt KEEP"},
		{"nxc smb h -u a -p one Summer.2024 three --shares", "Summer.2024", "--shares"},
		{"nxc smb h -u a -p one Summer.2024 three --shares", "three", "--shares"},
		{"mysql -u docker -pprobeDock45 KEEP", "probeDock45", "KEEP"},
		{"{name: DB_PASSWORD, value: probeFlow39}", "probeFlow39", "name: DB_PASSWORD"},
		{"env: [{value: 'probe flow 40', name: API_TOKEN}]", "probe flow 40", "name: API_TOKEN"},
		{"- name: DB_PASSWORD\n\n  # rotated\n  value: probeGap41\nKEEP", "probeGap41", "KEEP"},
		{"- value: probeFirst42\n  name: DB_PASSWORD\nKEEP", "probeFirst42", "name: DB_PASSWORD"},
		{"value: \"probe first 43\"\n# why\nname: client_secret", "probe first 43", "name: client_secret"},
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
		`{"command":"mysql -u root -p","timeout":30}`,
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
		"tool --password \"$DB_PASSWORD\" --user app",
		"tool --password \"${DB_PASSWORD}\" --user app",
		"- name: LOG_LEVEL\n  value: debug",
		"- name: DB_PASSWORD\n  valueFrom:\n    fieldRef: app",
		"- name: USER\n  value: probeUser\n- name: DB_PASSWORD\n  valueFrom:\n    fieldRef: app",
		"{name: LOG_LEVEL, value: debug}",
		"hydra -L u.txt -P p.txt h; ssh -p 22 root@host",
		"nxc smb h ; nmap -p 445 h",
		"nxc smb h then nmap -p 445 h",
		"hydra found it, so ssh -p 2222 root@host works",
		"hydra showed we can ssh -p 2222 root@host",
		// A target after the password list is not one of the passwords.
		"nxc smb -u a -p $PW 10.0.0.5",
		"nxc ssh h failed, so ssh -p 2222 10.0.0.5",
	} {
		if got := redactText(t, in); got != in {
			t.Errorf("%q: got %q", in, got)
		}
	}
}

func TestExportRedactorPasswordListStopsAtTarget(t *testing.T) {
	got := redactText(t, "nxc smb -u a -p probeList44 10.0.0.5 dc01.corp.test\nKEEP 10.0.0.5 dc01.corp.test")
	// The name is hidden in the list, as nxc would read it, and nowhere else.
	if strings.Contains(got, "probeList44") || strings.Count(got, "10.0.0.5") != 2 || !strings.HasSuffix(got, "\nKEEP 10.0.0.5 dc01.corp.test") {
		t.Errorf("got %q", got)
	}
}

// A target can set any word as a cookie, a real password included.
func TestExportRedactorCookieEchoKeepsPasswordHidden(t *testing.T) {
	got := redactText(t, "password=CorrectHorse&x=1\nSet-Cookie: last=CorrectHorse\nwelcome CorrectHorse KEEP")
	if strings.Contains(got, "CorrectHorse") || !strings.Contains(got, "KEEP") {
		t.Errorf("got %q", got)
	}
}

// Only a value that looks generated is removed away from its cookie.
func TestExportRedactorCookieTextStaysElsewhere(t *testing.T) {
	for _, value := range []string{"**Critical**", "log4shell", "/api/v1/users", "%2Fapi%2Fv1%2Fusers", "CVE-2021-44228", "getElementById", "(Administrator)",
		"getElementsByTagName", "ClassPathXmlApplicationContext", "log4j2.formatMsgNoLookups"} {
		prose := "KEEP " + strings.ReplaceAll(value, "%2F", "/") + " affects the host"
		in := "Set-Cookie: a=" + value + "\n\n" + prose
		if got := redactText(t, in); !strings.Contains(got, prose) || !strings.Contains(got, "a=[REDACTED]") {
			t.Errorf("%q: got %q", value, got)
		}
	}
}

// A value is removed elsewhere only in the forms that look generated themselves.
func TestExportRedactorCookieDecodedTextStaysElsewhere(t *testing.T) {
	for value, text := range map[string]string{
		"Apache+Log4j2":                              "Apache Log4j2",
		`\u0076\u0075\u006c\u006e\u0065rability`:     "vulnerability",
		"token%3Dvulnerability":                      "vulnerability",
		"%7B%22password%22%3A%22vulnerability%22%7D": "vulnerability",
	} {
		for _, head := range []string{"Set-Cookie: a=" + value, "Cookie: a=" + value, "curl -b 'a=" + value + "' http://h/"} {
			prose := "KEEP " + text + " affects the host"
			if got := redactText(t, head+"\n\n"+prose); !strings.Contains(got, prose) || !strings.Contains(got, "[REDACTED]") {
				t.Errorf("%q: got %q", head, got)
			}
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
	} {
		for _, in := range []string{head + "\n\n" + prose, prose + "\n\n" + head} {
			got := redactText(t, in)
			if !strings.Contains(got, prose) || !strings.Contains(got, "[REDACTED]") {
				t.Errorf("%q: got %q", in, got)
			}
		}
	}
	for _, value := range []string{"setCk7Qz%2Fsecret9Xa", "ckSecret+one/abc=", "xKj7QpLm2NzRt", "550e8400-e29b-41d4-a716-446655440000"} {
		got := redactText(t, "Set-Cookie: sid="+value+"\nreplayed "+value+" KEEP")
		if strings.Contains(got, value) || !strings.Contains(got, "KEEP") {
			t.Errorf("token %q: got %q", value, got)
		}
	}
}
