package pki

import (
	"net"
	"os"
	"runtime"
	"testing"
)

func TestInitIssueAndValidate(t *testing.T) {
	root := t.TempDir()
	caDir := root + "/ca"
	ca, err := InitCA(caDir)
	if err != nil {
		t.Fatalf("InitCA: %v", err)
	}
	if !ca.IsCA {
		t.Fatal("CA certificate is not a CA")
	}
	if runtime.GOOS != "windows" {
		st, err := os.Stat(caDir + "/" + CAKeyFile)
		if err != nil {
			t.Fatalf("stat CA key: %v", err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("CA key mode = %04o, want 0600", st.Mode().Perm())
		}
	}

	issued, err := Issue(IssueOptions{
		CACertFile: caDir + "/" + CACertFile,
		CAKeyFile:  caDir + "/" + CAKeyFile,
		Name:       "a",
		DNSNames:   []string{"a.example.test"},
		IPs:        []net.IP{net.ParseIP("192.0.2.10")},
		Days:       30,
		OutDir:     root + "/a",
	})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if issued.Serial.Sign() <= 0 {
		t.Fatal("serial must be positive")
	}
	if runtime.GOOS != "windows" {
		st, err := os.Stat(issued.KeyFile)
		if err != nil {
			t.Fatalf("stat node key: %v", err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("node key mode = %04o, want 0600", st.Mode().Perm())
		}
	}

	leaf, err := ValidateNode(issued.CertFile, issued.KeyFile, caDir+"/"+CACertFile, "a", true, true)
	if err != nil {
		t.Fatalf("ValidateNode: %v", err)
	}
	if leaf.Subject.CommonName != "a" {
		t.Fatalf("CN = %q", leaf.Subject.CommonName)
	}
	if err := VerifyChain(caDir+"/"+CACertFile, issued.CertFile, "a.gogogo.internal"); err != nil {
		t.Fatalf("verify internal SAN: %v", err)
	}
	if err := VerifyChain(caDir+"/"+CACertFile, issued.CertFile, "a.example.test"); err != nil {
		t.Fatalf("verify explicit SAN: %v", err)
	}
	if err := VerifyChain(caDir+"/"+CACertFile, issued.CertFile, "192.0.2.10"); err != nil {
		t.Fatalf("verify IP SAN: %v", err)
	}
	if err := VerifyChain(caDir+"/"+CACertFile, issued.CertFile, "wrong.example.test"); err == nil {
		t.Fatal("wrong SAN verified")
	}
}

func TestValidateNodeRejectsCACertificate(t *testing.T) {
	root := t.TempDir()
	caDir := root + "/ca"
	if _, err := InitCA(caDir); err != nil {
		t.Fatalf("InitCA: %v", err)
	}
	if _, err := ValidateNode(
		caDir+"/"+CACertFile,
		caDir+"/"+CAKeyFile,
		caDir+"/"+CACertFile,
		"",
		false,
		false,
	); err == nil {
		t.Fatal("CA certificate accepted as a node certificate")
	}
}

func TestValidateNodeRejectsNameMismatch(t *testing.T) {
	root := t.TempDir()
	caDir := root + "/ca"
	if _, err := InitCA(caDir); err != nil {
		t.Fatalf("InitCA: %v", err)
	}
	issued, err := Issue(IssueOptions{
		CACertFile: caDir + "/" + CACertFile,
		CAKeyFile:  caDir + "/" + CAKeyFile,
		Name:       "a",
		Days:       1,
		OutDir:     root + "/a",
	})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if _, err := ValidateNode(issued.CertFile, issued.KeyFile, caDir+"/"+CACertFile, "b", true, true); err == nil {
		t.Fatal("CN mismatch accepted")
	}
}

func TestIssueRefusesOverwrite(t *testing.T) {
	root := t.TempDir()
	caDir := root + "/ca"
	if _, err := InitCA(caDir); err != nil {
		t.Fatalf("InitCA: %v", err)
	}
	opts := IssueOptions{
		CACertFile: caDir + "/" + CACertFile,
		CAKeyFile:  caDir + "/" + CAKeyFile,
		Name:       "a",
		Days:       1,
		OutDir:     root + "/a",
	}
	if _, err := Issue(opts); err != nil {
		t.Fatalf("first issue: %v", err)
	}
	if _, err := Issue(opts); err == nil {
		t.Fatal("second issue overwrote existing files")
	}
}

func TestIssueValidation(t *testing.T) {
	root := t.TempDir()
	caDir := root + "/ca"
	if _, err := InitCA(caDir); err != nil {
		t.Fatalf("InitCA: %v", err)
	}
	base := IssueOptions{
		CACertFile: caDir + "/" + CACertFile,
		CAKeyFile:  caDir + "/" + CAKeyFile,
		Name:       "a",
		Days:       1,
	}
	badName := base
	badName.Name = "../a"
	badName.OutDir = root + "/bad"
	if _, err := Issue(badName); err == nil {
		t.Fatal("invalid name accepted")
	}
	badDays := base
	badDays.Days = 3651
	badDays.OutDir = root + "/bad-days"
	if _, err := Issue(badDays); err == nil {
		t.Fatal("excessive validity accepted")
	}
	badCA := base
	badCA.Name = "b"
	badCA.CACertFile = root + "/missing.crt"
	badCA.CAKeyFile = caDir + "/" + CAKeyFile
	badCA.OutDir = root + "/bad-ca"
	if _, err := Issue(badCA); err == nil {
		t.Fatal("missing CA accepted")
	}
}

func TestParseSerial(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want string
	}{
		{"123", "123"},
		{"0x7b", "123"},
		{"0X7B", "123"},
		{" 42 ", "42"},
	} {
		n, err := ParseSerial(tc.in)
		if err != nil {
			t.Fatalf("ParseSerial(%q): %v", tc.in, err)
		}
		if got := SerialString(n); got != tc.want {
			t.Fatalf("ParseSerial(%q) = %s, want %s", tc.in, got, tc.want)
		}
	}
	for _, in := range []string{"", "0", "-1", "0x", "zzz"} {
		if _, err := ParseSerial(in); err == nil {
			t.Fatalf("ParseSerial(%q) accepted", in)
		}
	}
}

func TestInitCARefusesOverwrite(t *testing.T) {
	dir := t.TempDir() + "/ca"
	if _, err := InitCA(dir); err != nil {
		t.Fatalf("InitCA: %v", err)
	}
	if _, err := InitCA(dir); err == nil {
		t.Fatal("InitCA overwrote existing CA")
	}
	if _, err := os.Stat(dir + "/" + CAKeyFile); err != nil {
		t.Fatalf("CA key missing after failed overwrite: %v", err)
	}
}

func TestLoadCAPoolRejectsNonCA(t *testing.T) {
	root := t.TempDir()
	caDir := root + "/ca"
	if _, err := InitCA(caDir); err != nil {
		t.Fatalf("InitCA: %v", err)
	}
	issued, err := Issue(IssueOptions{
		CACertFile: caDir + "/" + CACertFile,
		CAKeyFile:  caDir + "/" + CAKeyFile,
		Name:       "a",
		Days:       1,
		OutDir:     root + "/a",
	})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if _, err := LoadCAPool(issued.CertFile); err == nil {
		t.Fatal("leaf certificate accepted as CA")
	}
}

func TestFingerprint(t *testing.T) {
	root := t.TempDir()
	caDir := root + "/ca"
	if _, err := InitCA(caDir); err != nil {
		t.Fatalf("InitCA: %v", err)
	}
	info, err := Inspect(caDir + "/" + CACertFile)
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if len(info.Fingerprint) != 95 {
		t.Fatalf("fingerprint length = %d, want 95", len(info.Fingerprint))
	}
	cert, err := LoadCertificate(caDir + "/" + CACertFile)
	if err != nil {
		t.Fatalf("LoadCertificate: %v", err)
	}
	if Fingerprint(cert) != info.Fingerprint {
		t.Fatal("fingerprint mismatch")
	}
	if _, err := LoadCertificate(root + "/missing"); err == nil {
		t.Fatal("missing certificate loaded")
	}
}
